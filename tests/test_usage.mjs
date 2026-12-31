// Synthetic inputs only. Assert the entire event and storage payloads at both boundaries.
import assert from "node:assert/strict";
import { test } from "node:test";
import { setupUsage } from "../domain_guard/static/usage.mjs";
import { collect, createCollector } from "../domain_guard/static/hosted-backend/usage.mjs";
import { report } from "../scripts/usage-report.mjs";

const host = "domainguard-check.vercel.app";
const env = {
    VERCEL_ENV: "production", DOMAIN_GUARD_USAGE: "1", USAGE_ACL_VERIFIED: "1",
    USAGE_EDGE_VERIFIED: "1", USAGE_URL: "https://fixture.upstash.io", USAGE_WRITE_TOKEN: "x".repeat(20)
};
const headers = {
    host, origin: "https://" + host, "sec-fetch-site": "same-origin", "content-length": "0",
    "sec-fetch-mode": "same-origin", "sec-fetch-dest": "empty",
    "x-usage": "dns_complete", "x-forwarded-for": "192.0.2.1", "user-agent": "private.example"
};
const request = {method: "POST", url: "/api/usage", headers};
const prohibited = ["private.example", "192.0.2.1", "Bearer fake", "user@example.org", "scan_id",
    "dns_complete?name=private.example", '{"findings":[]}', "__proto__", "tls_pass"];

function browserStorage(t, locks) {
    const storage = new Map();
    const original = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
    const originalLocks = Object.getOwnPropertyDescriptor(navigator, "locks");
    Object.defineProperty(navigator, "locks", {configurable: true, value: locks});
    Object.defineProperty(globalThis, "localStorage", {configurable: true, value: {
        getItem: key => storage.get(key), setItem: (key, value) => storage.set(key, value),
        removeItem: key => storage.delete(key)
    }});
    t.after(() => {
        if(originalLocks) Object.defineProperty(navigator, "locks", originalLocks);
        else delete navigator.locks;
        if(original) Object.defineProperty(globalThis, "localStorage", original);
        else delete globalThis.localStorage;
    });
    return storage;
}

test("opt-in counts one view per document, one daily marker and each attempt separately", t => {
    const storage = browserStorage(t);
    const sent = [];
    t.mock.method(globalThis, "fetch", async (...args) => {
        sent.push(args);
        throw new Error("offline");
    });
    const first = tab();
    assert.equal(first.begin(), undefined);
    assert.equal(storage.size, 0);
    assert.equal(sent.length, 0);
    first.select(true);
    first.select(true);
    const count = first.begin();
    for(const event of prohibited) count(event);
    count("dns_started");
    count("dns_started");
    first.begin()("dns_started");
    assert.deepEqual([...storage], [["dg-usage-day", new Date().toISOString().slice(0, 10)]]);
    const second = tab();
    second.select(true);
    second.select(false);
    assert.equal(storage.size, 0);
    assert.deepEqual(sent.map(([, options]) => options.headers["X-Usage"]),
        ["views", "daily_browsers", "dns_started", "dns_started", "views"]);
    for(const [url, options] of sent) {
        assert.equal(url, "/api/usage");
        assert.deepEqual(options, {
            headers: {"X-Usage": options.headers["X-Usage"]}, method: "POST", mode: "same-origin",
            redirect: "error", credentials: "omit", referrer: "", referrerPolicy: "same-origin",
            cache: "no-store", signal: options.signal
        });
        assert.ok(options.signal instanceof AbortSignal);
    }
});

test("invalid settings and noncanonical requests never reach the store", async () => {
    let writes = 0;
    const store = () => { writes++; };
    for(const override of [{VERCEL_ENV: "preview"}, {DOMAIN_GUARD_USAGE: ""}, {USAGE_ACL_VERIFIED: ""},
        {USAGE_EDGE_VERIFIED: ""}, {USAGE_WRITE_TOKEN: ""}, {USAGE_URL: "https://fixture.upstash.io@evil.example"}]) {
        assert.equal(await collect(request, {...env, ...override}, store), 404);
    }
    for(const override of [{method: "GET"}, {url: "/api/usage?secret"}]) {
        assert.equal(await collect({...request, ...override}, env, store), 400);
    }
    const invalidHeaders = [
        {host: "preview.vercel.app"}, {origin: "null"}, {"sec-fetch-site": "cross-site"},
        {"sec-fetch-mode": "cors"}, {"sec-fetch-dest": "document"}, {referer: "https://private.example"},
        {"content-length": "1"}, {"transfer-encoding": "chunked"}, {cookie: "id"}, {authorization: "fake"},
        ...prohibited.map(value => ({"x-usage": value}))
    ];
    for(const name of ["origin", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "content-length"]) {
        const incomplete = {...headers};
        delete incomplete[name];
        assert.equal(await collect({...request, headers: incomplete}, env, store), 400);
    }
    for(const fields of invalidHeaders) {
        const invalid = {...request, headers: {...headers, ...fields}};
        assert.equal(await collect(invalid, env, store), 400);
    }
    assert.equal(writes, 0);
});

test("UTC counters expire at a fixed boundary and never forward client metadata", async () => {
    const writes = [];
    const store = async (...args) => {
        writes.push(args);
        return Response.json(JSON.parse(args[1].body).map(() => ({result: 1})));
    };
    for(const day of ["2028-02-29", "2028-03-01"]) {
        assert.equal(await collect(request, env, store, new Date(day)), 204);
        const minute = Date.parse(day) / 60000;
        const burst = "dg:limits:v1:m:" + minute;
        const daily = "dg:limits:v1:d:" + day;
        assert.deepEqual(JSON.parse(writes.at(-2)[1].body), [
            ["HINCRBY", burst, "attempts", 1], ["EXPIREAT", burst, minute * 60 + 120],
            ["HINCRBY", daily, "attempts", 1], ["EXPIREAT", daily, minute * 60 + 86460]
        ]);
        const [url, options] = writes.at(-1);
        assert.equal(url, env.USAGE_URL + "/multi-exec");
        assert.equal(options.redirect, "error");
        assert.deepEqual(options.headers, {Authorization: "Bearer " + env.USAGE_WRITE_TOKEN, "Content-Type": "application/json"});
        const key = "dg:usage:v1:" + day;
        assert.deepEqual(JSON.parse(options.body), [
            ["HINCRBY", key, "dns_complete", 1], ["EXPIREAT", key, Date.parse(day) / 1000 + 7776000]
        ]);
    }
    assert.equal(writes.length, 4);
});

test("ambiguous writes, partial failures and timeouts return failure without retries", async () => {
    let calls = 0;
    for(const result of [null, new Response(null, {status: 429}), Response.json([{result: 1}, {error: "ACL"}])]) {
        const status = await collect(request, env, async () => {
            calls++;
            if(!result) throw new Error("timeout");
            return result;
        });
        assert.equal(status, 503);
    }
    assert.equal(calls, 3);
});

test("private report handles missing days, rejects broken responses and sums an inclusive range", async () => {
    const read = {...env, USAGE_READ_TOKEN: "read"};
    const first = "2028-02-28";
    const last = "2028-03-01";
    const rows = await report(first, last, read, async (url, options) => {
        assert.equal(url, env.USAGE_URL + "/pipeline");
        assert.equal(options.headers.Authorization, "Bearer read");
        const queries = JSON.parse(options.body);
        assert.equal(queries[1][1], "dg:usage:v1:2028-02-29");
        assert.ok(queries.every(query => query[0] === "HMGET"));
        return Response.json(["3", null, "7"].map(value => ({result: Array(9).fill(value)})));
    });
    assert.equal(rows[1].date, "2028-02-29 (no data)");
    assert.equal(rows.at(-1).dns_complete, 10);
    const missing = async () => Response.json([{result: Array(9).fill(null)}]);
    await assert.rejects(report(first, first, read, missing), /No observations/);
    await assert.rejects(report(last, first, read), /consecutive/);
    await assert.rejects(report(first, "2028-02-30", read), /dates/);
    await assert.rejects(report(first, first, read, async () => Response.json([{error: "ACL"}])), /Invalid/);
});

test("concurrent replay across instances is capped, then warm instances shed traffic locally", async () => {
    const counters = new Map();
    let calls = 0;
    const store = async (_, options) => {
        calls++;
        const results = JSON.parse(options.body).map(([command, key]) => {
            if(command === "EXPIREAT") return {result: 1};
            const count = (counters.get(key) ?? 0) + 1;
            counters.set(key, count);
            return {result: count};
        });
        return Response.json(results);
    };
    const instances = [createCollector(), createCollector()];
    const now = new Date("2028-02-29T23:59:59Z");
    const responses = await Promise.all(Array.from({length: 80}, (_, i) =>
        instances[i % 2](request, env, store, now)
    ));
    assert.equal(responses.filter(status => status === 204).length, 30);
    assert.equal(responses.filter(status => status === 429).length, 50);
    assert.equal(counters.get("dg:usage:v1:2028-02-29"), 30);
    assert.equal(calls, 90);
    for(const instance of instances) assert.equal(await instance(request, env, store, now), 429);
    assert.equal(calls, 90);

    const next = new Date("2028-03-01T00:00:00Z");
    counters.set("dg:limits:v1:d:2028-03-01", 999);
    assert.equal(await instances[0](request, env, store, next), 204);
    assert.equal(await instances[1](request, env, store, next), 429);
    assert.equal(counters.get("dg:usage:v1:2028-03-01"), 1);
    const later = new Date("2028-03-01T00:01:00Z");
    for(const instance of instances) assert.equal(await instance(request, env, store, later), 429);
    assert.equal(calls, 93);
    assert.equal(await instances[0](request, env, store, new Date("2028-03-02")), 204);
});

test("counter failures never retry or report success after an admission", async () => {
    for(const replies of [[], [{result: 1}, {result: 0}], [{error: "ACL"}, {result: 1}], null]) {
        let calls = 0;
        const store = async () => {
            calls++;
            if(calls === 1) return Response.json(Array(4).fill({result: 1}));
            if(!replies) throw new Error("timeout");
            return Response.json(replies);
        };
        assert.equal(await createCollector()(request, env, store), 503);
        assert.equal(calls, 2);
    }
});

function tab() {
    const choice = {parentElement: {}, addEventListener(type, callback) { this[type] = callback; }};
    const begin = setupUsage(choice);
    return {begin, select(checked) {
        choice.checked = checked;
        choice.change();
    }};
}

test("withdrawal cancels pending telemetry, isolates tabs and never revives earlier callbacks", async t => {
    const sent = [];
    t.mock.method(globalThis, "fetch", (_, options) => new Promise((resolve, reject) => {
        const {signal, headers} = options;
        sent.push({event: headers["X-Usage"], signal});
        signal.addEventListener("abort", () => reject(signal.reason), {once: true});
    }));
    const pending = [];
    const storage = browserStorage(t, {request: (name, options, run) => pending.push(run)});
    t.mock.timers.enable({apis: ["Date"], now: Date.parse("2028-02-29T23:59:59Z")});
    const first = tab();
    const second = tab();
    first.select(true);
    second.select(true);
    pending.shift()();
    pending.shift()();
    assert.deepEqual(sent.map(item => item.event), ["views", "views", "daily_browsers"]);
    const check = first.begin();
    check("dns_started");
    first.select(false);
    assert.deepEqual(sent.map(item => item.signal.aborted), [true, false, true, true]);
    assert.equal(first.begin(), undefined);
    assert.equal(storage.size, 0);
    first.select(true);
    pending.shift()();
    check("dns_complete");
    assert.equal(sent.length, 4);
    second.begin()("dns_started");
    assert.equal(sent.at(-1).event, "dns_started");
    assert.equal(sent.length, 5);
    first.select(false);
    first.select(true);
    first.select(false);
    pending.shift()();
    assert.equal(storage.size, 0);
    t.mock.timers.tick(1000);
    first.select(true);
    pending.shift()();
    assert.equal(storage.get("dg-usage-day"), "2028-03-01");
    assert.equal(sent.at(-1).event, "daily_browsers");
    assert.equal(sent.length, 6);
    storage.clear();
    const third = tab();
    third.select(true);
    pending.shift()();
    assert.deepEqual(sent.slice(6).map(item => item.event), ["views", "daily_browsers"]);
    for(const page of [first, second, third]) page.select(false);
    assert.ok(sent.every(item => item.signal.aborted));
});

test("blocked storage suppresses the estimate without blocking consent or withdrawal", t => {
    browserStorage(t);
    Object.defineProperty(globalThis, "localStorage", {configurable: true, get() {
        throw new Error("storage denied");
    }});
    const events = [];
    t.mock.method(globalThis, "fetch", async (_, options) => events.push(options.headers["X-Usage"]));
    const page = tab();
    page.select(true);
    const check = page.begin();
    check("dns_started");
    page.select(false);
    check("dns_complete");
    assert.deepEqual(events, ["views", "dns_started"]);
});
