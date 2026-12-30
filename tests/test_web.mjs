import assert from "node:assert/strict";
import { test } from "node:test";
import { demoReport } from "../domain_guard/static/demo.mjs";
import { normalizeDomain, normalizeScanInput } from "../domain_guard/static/input.mjs";
import { describeReport, renderReport } from "../domain_guard/static/render.mjs";

test("domain input accepts only the documented ASCII hostname shape", () => {
    assert.equal(normalizeDomain(" EXAMPLE.COM "), "example.com");
    for(const value of ["", "localhost", "http://example.com", "example.com:443", "127.0.0.1", "example.com/", "éxample.com", "xn--bcher-kva.example", "example.com\x1b[31m", "example.com."]) {
        assert.equal(normalizeDomain(value), null, value);
    }
});

test("website input extracts the hostname from HTTP and HTTPS URLs", () => {
    const cases = [
        ["google.com", "google.com"],
        ["https://google.com", "google.com"],
        ["http://google.com", "google.com"],
        ["https://www.google.com/search?q=test", "www.google.com"],
        ["  HTTPS://WWW.GOOGLE.COM:8443/@user?q=a%20b#results  ", "www.google.com"],
        ["  WWW.GOOGLE.COM  ", "www.google.com"],
    ];
    for(const [input, hostname] of cases) assert.equal(normalizeScanInput(input), hostname, input);
});

test("website input rejects invalid, ambiguous, and disallowed URLs", () => {
    const longestHostname = [...Array(3).fill("a".repeat(63)), "b".repeat(57), "com"].join(".");
    const longPrefix = "https://google.com/";
    const invalid = [
        "ftp://google.com", "javascript:google.com", "//google.com", "google.com/search",
        "https:google.com", "https:/google.com", "https:///google.com", "https://", "https://?q=google.com",
        "https://google.com:", "https://google.com:65536", "https://google.com:bad",
        "https://google.com\\search", "https://google.com/a b", "https://google.com/?q=%bad%",
        "https://user:pass@google.com", "https://@google.com", "https://google.com@other.com",
        "https://%67oogle.com", "https://127.0.0.1", "http://[::1]", "https://0x7f000001", "https://8.8.8.8",
        "https://localhost", "https://service.internal", "https://service.home.arpa", "https://google.com.",
        "https://éxample.com", "https://xn--bcher-kva.com", "https://google.com/café",
        "https://google.com/path\n", "\tgoogle.com", "\u00a0google.com",
        `https://${"a".repeat(64)}.com`, `https://${longestHostname}m`,
        longPrefix + "a".repeat(513 - longPrefix.length),
    ];
    for(const input of invalid) assert.equal(normalizeScanInput(input), null, input);
    assert.equal(normalizeScanInput(`https://${longestHostname}/path`), longestHostname);
    assert.equal(normalizeScanInput(longPrefix + "a".repeat(512 - longPrefix.length)), "google.com");
    assert.equal(normalizeScanInput(null), null);
});

test("report description distinguishes absent, failed, and verified checks", () => {
    const view = describeReport(demoReport);
    assert.equal(view.domain, "example.com");
    assert.equal(view.groups.length, 3);
    assert.equal(view.groups[0].items[1].label, "Not found");
    assert.equal(view.groups[1].items[0].label, "Verified");
    assert.equal(view.groups[2].items[1].label, "Not found");
});

test("untrusted DNS values are assigned as text, never parsed as HTML", () => {
    const nodes = new Map();
    const created = [];
    globalThis.document = {
        createElement(tag) {
            const node = {tag, className: "", textContent: "", children: [], append(...items) { this.children.push(...items); }, replaceChildren() { this.children = []; }};
            created.push(node);
            return node;
        },
        getElementById(id) {
            if(!nodes.has(id)) nodes.set(id, {textContent: "", hidden: true, children: [], append(...items) { this.children.push(...items); }, replaceChildren() { this.children = []; }});
            return nodes.get(id);
        }
    };
    const payload = "<img src=x onerror=alert(1)>";
    renderReport({domain: "example.com", status: "complete", records: {TXT: {status: "found", values: [payload]}}});
    assert.ok(created.some(node => node.tag === "li" && node.textContent === payload));
    assert.ok(!created.some(node => node.tag === "img"));
    assert.equal(nodes.get("results").hidden, false);
    for(const values of [['0 iodef "mailto:reports@example.com"'], ['0 issue "example.com"'], ['0 unknown "value"']]) {
        created.length = 0;
        renderReport({domain: "example.com", status: "complete", records: {CAA: {status: "found", values}}});
        const outcome = created.find(node => node.className === "finding-outcome");
        assert.match(outcome.textContent, /CAA records were found/);
        assert.doesNotMatch(outcome.textContent, /restrictions are published/);
        assert.ok(created.some(node => node.tag === "li" && node.textContent === values[0]));
    }
    created.length = 0;
    renderReport({domain: "example.com", status: "complete", records: {CAA: {status: "missing", values: []}}});
    assert.equal(created.find(node => node.className === "finding-outcome").textContent,
        "Not published. This setting is optional in many configurations.");
    delete globalThis.document;
});

test("real engine statuses and unsafe status keys are handled", () => {
    const view = describeReport({domain: "example.com", checks: {https: {status: "pass"}, tls: {status: "fail"}, headers: {status: "constructor"}}});
    assert.deepEqual(view.groups[0].items.map(item => item.label), ["Verified", "Failed", "Unavailable"]);
    assert.equal(normalizeDomain("\nexample.com"), null);
    assert.equal(normalizeDomain("\u212a.com"), null);
    assert.equal(normalizeDomain("example.internal"), null);
});
