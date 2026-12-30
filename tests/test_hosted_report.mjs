import assert from "node:assert/strict";
import { test } from "node:test";
import { canRequestHosted, mergeHosted, requestHosted } from "../domain_guard/static/hosted-report.mjs";
import { exportReport } from "../domain_guard/static/report.mjs";
import { actionDocument } from "../domain_guard/static/action-plan.mjs";
import { describeReport } from "../domain_guard/static/render.mjs";

const domain = "domainguard-check.vercel.app";
const dns = {domain, scope: "dns-email", status: "complete", records: {A: {status: "found", values: ["1.1.1.1"]}}, checks: {https: {status: "skipped"}, tls: {status: "skipped"}, headers: {status: "skipped"}, redirects: {status: "skipped"}}, spf: {status: "missing"}};
const probe = {domain, schema_version: 1, scope: "hosted-web-probe", status: "complete", addresses: ["1.1.1.1"], checks: {https: {status: "pass", status_code: 200}, tls: {status: "pass", expires: "2027-01-01", days_remaining: 40}, headers: {status: "warning", findings: [{name: "X-Content-Type-Options", status: "warning", message: "Missing"}]}, redirects: {status: "info"}}, records: {}};

const readyResponse = () => new Response(null, {status: 204, headers: {"X-DomainGuard-Hosted": "enabled", "X-DomainGuard-Pilot": domain}});

test("only HTTPS Vercel sites check capability and the input-free button requires Preview", () => {
    assert.equal(canRequestHosted(domain, {protocol: "https:", hostname: "preview-123.vercel.app"}), true);
    assert.equal(canRequestHosted(domain, {protocol: "https:", hostname: domain}), true);
    assert.equal(canRequestHosted("owner-approved.org", {protocol: "https:", hostname: domain}), true);
    assert.equal(canRequestHosted(null, {protocol: "https:", hostname: domain}), false);
    assert.equal(canRequestHosted(null, {protocol: "https:", hostname: "preview-123.vercel.app"}), true);
    assert.equal(canRequestHosted(domain, {protocol: "https:", hostname: "other.example.com"}), false);
    assert.equal(canRequestHosted("localhost", {protocol: "https:", hostname: "preview-123.vercel.app"}), false);
    assert.equal(canRequestHosted(domain, {protocol: "http:", hostname: "preview-123.vercel.app"}), false);
});

test("the standalone pilot posts only the canonical hostname returned by Preview", async () => {
    const posts = [];
    for(const pilot of [null, "*.example.com", "a.example.com,b.example.com", "fixture.example.com"]) {
        const run = requestHosted(null, new AbortController().signal, async (_, options) => {
            if(options.method === "GET") {
                const headers = new Headers({"X-DomainGuard-Hosted": "enabled"});
                if(pilot) headers.set("X-DomainGuard-Pilot", pilot);
                return new Response(null, {status: 204, headers});
            }
            posts.push(JSON.parse(options.body));
            return Response.json({...probe, domain: pilot});
        });
        if(pilot === "fixture.example.com") await run;
        else await assert.rejects(run, /unavailable/);
    }
    assert.deepEqual(posts, [{domain: "fixture.example.com"}]);
});

test("same-domain hosted observations merge with DNS and retain export provenance", () => {
    const combined = mergeHosted(dns, probe);
    assert.equal(combined.scope, "hosted-combined");
    assert.equal(combined.status, "complete");
    assert.equal(combined.records.A.status, "found");
    assert.equal(combined.checks.tls.status, "pass");
    assert.equal(combined.sources.website, "isolated hosted website probe");
    assert.equal(exportReport(combined, false).source, "hosted-website");
    assert.match(actionDocument(combined), /isolated HTTPS website observations/);
    const view = describeReport(combined);
    assert.equal(view.groups.find(group => group.name === "HTTPS & TLS").items.length, 4);
});

test("invalid, mismatched and incomplete probe responses fail closed", () => {
    for(const change of [{domain: "other.example.com"}, {scope: "local-scan"}, {checks: {https: {status: "pass"}}}]) {
        assert.throws(() => mergeHosted(dns, {...probe, ...change}), /Invalid hosted probe result/);
    }
    assert.equal(mergeHosted(dns, {...probe, status: "incomplete"}).status, "incomplete");
    assert.equal(mergeHosted({...dns, status: "incomplete"}, probe).status, "incomplete");
    const another = "other.example.com";
    assert.equal(mergeHosted({...dns, domain: another}, {...probe, domain: another}).domain, another);
});

test("a disabled hosted capability never receives a domain", async () => {
    for(const unavailable of [
        () => new Response("", {status: 404}),
        () => new Response(null, {status: 204}),
        () => new Response("unrecognized readiness response"),
        () => { throw new DOMException("Capability timed out", "TimeoutError"); },
        () => { throw new Error("Capability unavailable"); }
    ]) {
        const observed = [];
        await assert.rejects(requestHosted(domain, new AbortController().signal, async (url, options) => {
            observed.push({url, options});
            return unavailable();
        }), /unavailable/i);
        assert.equal(observed.length, 1);
        assert.equal(observed[0].url, "/api/hosted-pilot");
        assert.equal(observed[0].options.method, "GET");
        assert.equal(observed[0].options.body, undefined);
        assert.equal(observed[0].options.cache, "no-store");
    }
});

test("hosted request is bounded and denied responses stay unavailable", async () => {
    const controller = new AbortController();
    const observed = [];
    const result = await requestHosted(domain, controller.signal, async (url, options) => {
        observed.push({url, options});
        return options.method === "GET" ? readyResponse() : new Response(JSON.stringify(probe));
    });
    assert.equal(result.scope, "hosted-web-probe");
    assert.deepEqual(observed.map(({url, options}) => [url, options.method]), [
        ["/api/hosted-pilot", "GET"], ["/api/hosted-pilot", "POST"]
    ]);
    assert.equal(observed[0].options.body, undefined);
    assert.deepEqual(JSON.parse(observed[1].options.body), {domain});
    await assert.rejects(requestHosted(domain, controller.signal, async (_, options) =>
        options.method === "GET" ? readyResponse() : new Response("", {status: 503})), /unavailable/);
    await assert.rejects(requestHosted(domain, controller.signal, async (_, options) =>
        options.method === "GET" ? readyResponse() : new Response("x".repeat(16385))), /too large/);
});

test("abort signal cancels pending hosted request", async () => {
    const controller = new AbortController();
    const methods = [];
    const pending = requestHosted(domain, controller.signal, async (_, options) => {
        methods.push(options.method);
        return new Promise((resolve, reject) => {
            options.signal.addEventListener("abort", () => reject(new DOMException("Cancelled", "AbortError")), {once: true});
        });
    });
    controller.abort();
    await assert.rejects(pending, {name: "AbortError"});
    assert.deepEqual(methods, ["GET"]);
});
