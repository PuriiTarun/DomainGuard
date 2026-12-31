// Synthetic inputs only. Assert the entire event and storage payloads at both boundaries.
import assert from "node:assert/strict";
import { test } from "node:test";
import { setupUsage } from "../domain_guard/static/usage.mjs";
import { collect } from "../domain_guard/static/hosted-backend/usage.mjs";
import { report } from "../scripts/usage-report.mjs";

const host = "domainguard-check.vercel.app";
const env = {
    VERCEL_ENV: "production", DOMAIN_GUARD_USAGE: "1", USAGE_ACL_VERIFIED: "1",
    USAGE_URL: "https://fixture.upstash.io", USAGE_WRITE_TOKEN: "x".repeat(20)
};
const headers = {
    host, origin: "https://" + host, "sec-fetch-site": "same-origin", "content-length": "0",
    "x-usage": "dns_complete", "x-forwarded-for": "192.0.2.1", "user-agent": "private.example"
};
const request = {method: "POST", url: "/api/usage", headers};
const prohibited = ["private.example", "192.0.2.1", "Bearer fake", "user@example.org", "scan_id",
    "dns_complete?name=private.example", '{"findings":[]}', "__proto__", "tls_pass"];

test("opt-in counts one view per document, one daily marker and each attempt separately", t => {
    const sent = [];
    t.mock.method(globalThis, "fetch", async (...args) => {
        sent.push(args);
        throw new Error("offline");
    });
    const storage = new Map();
    const original = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
    Object.defineProperty(globalThis, "localStorage", {configurable: true, value: {
        getItem: key => storage.get(key), setItem: (key, value) => storage.set(key, value),
        removeItem: key => storage.delete(key)
    }});
    t.after(() => {
        if(original) Object.defineProperty(globalThis, "localStorage", original);
        else delete globalThis.localStorage;
    });
    const choice = {parentElement: {}, addEventListener(type, fn) { this[type] = fn; }};
    const begin = setupUsage(choice);
    assert.equal(begin(), undefined);
    assert.equal(storage.size, 0);
    assert.equal(sent.length, 0);
    choice.checked = true;
    choice.change();
    choice.change();
    const count = begin();
    for(const event of prohibited) count(event);
    count("dns_started");
    count("dns_started");
    begin()("dns_started");
    assert.deepEqual([...storage], [["dg-usage-day", new Date().toISOString().slice(0, 10)]]);
    setupUsage(choice);
    choice.checked = true;
    choice.change();
    choice.checked = false;
    choice.change();
    assert.equal(storage.size, 0);
    assert.deepEqual(sent.map(([, options]) => options.headers["X-Usage"]),
        ["views", "daily_browsers", "dns_started", "dns_started", "views"]);
    for(const [url, options] of sent) {
        assert.equal(url, "/api/usage");
        assert.deepEqual(options, {
            headers: {"X-Usage": options.headers["X-Usage"]}, method: "POST", mode: "same-origin",
            redirect: "error", credentials: "omit", referrerPolicy: "no-referrer",
            cache: "no-store", signal: options.signal
        });
        assert.ok(options.signal instanceof AbortSignal);
    }
});

test("invalid settings and noncanonical requests never reach the store", async () => {
    let writes = 0;
    const store = () => { writes++; };
    for(const override of [{VERCEL_ENV: "preview"}, {DOMAIN_GUARD_USAGE: ""}, {USAGE_ACL_VERIFIED: ""},
        {USAGE_WRITE_TOKEN: ""}, {USAGE_URL: "https://fixture.upstash.io@evil.example"}]) {
        assert.equal(await collect(request, {...env, ...override}, store), 404);
    }
    for(const override of [{method: "GET"}, {url: "/api/usage?secret"}]) {
        assert.equal(await collect({...request, ...override}, env, store), 400);
    }
    const invalidHeaders = [
        {host: "preview.vercel.app"}, {origin: "null"}, {"sec-fetch-site": "cross-site"},
        {"content-length": "1"}, {"transfer-encoding": "chunked"}, {cookie: "id"}, {authorization: "fake"},
        ...prohibited.map(value => ({"x-usage": value}))
    ];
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
        return Response.json([{result: 1}, {result: 1}]);
    };
    for(const day of ["2028-02-29", "2028-03-01"]) {
        assert.equal(await collect(request, env, store, new Date(day)), 204);
        const [url, options] = writes.at(-1);
        assert.equal(url, env.USAGE_URL + "/multi-exec");
        assert.equal(options.redirect, "error");
        assert.deepEqual(options.headers, {Authorization: "Bearer " + env.USAGE_WRITE_TOKEN, "Content-Type": "application/json"});
        const key = "dg:usage:v1:" + day;
        assert.deepEqual(JSON.parse(options.body), [
            ["HINCRBY", key, "dns_complete", 1], ["EXPIREAT", key, Date.parse(day) / 1000 + 7776000]
        ]);
    }
    assert.equal(writes.length, 2);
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
