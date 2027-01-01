import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { offerAnalytics } from "../domain_guard/static/consent.mjs";
import { exportReport } from "../domain_guard/static/report.mjs";
import { normalizeDomain } from "../domain_guard/static/input.mjs";

function fixture() {
    const nodes = new Map();
    function node() {
        return {textContent: "", value: "", hidden: false, disabled: true, children: [], handlers: {}, attributes: {},
            setAttribute(name, value) { this.attributes[name] = value; },
            append(...items) { this.children.push(...items); }, replaceChildren() { this.children = []; },
            addEventListener(event, callback) { this.handlers[event] = callback; }, focus() {}, scrollIntoView() {}};
    }
    globalThis.document = {
        documentElement: {dataset: {}},
        createElement() { return node(); },
        getElementById(id) { if(!nodes.has(id)) nodes.set(id, node()); return nodes.get(id); }
    };
    return globalThis.document.getElementById;
}

function restore() {
    delete globalThis.document;
    delete globalThis.location;
}

test("copied reports distinguish demonstration from actual scan data", () => {
    const report = {domain: "example.com"};
    assert.deepEqual(exportReport(report, true), {source: "synthetic-example", report});
    assert.deepEqual(exportReport(report, false), {source: "local-scan", report});
});

test("special-use names and oversized input are rejected in the frontend", () => {
    for(const name of ["home.arpa", "host.localdomain", "host.alt", "host.corp", "host.intranet", "host.private", " ".repeat(512) + "example.com"]) assert.equal(normalizeDomain(name), null);
});

test("non-loopback HTTP demonstration never calls an API", async () => {
    const get = fixture();
    const originalFetch = globalThis.fetch;
    globalThis.location = {protocol: "http:", hostname: "demo.example.com"};
    let requests = 0;
    globalThis.fetch = () => { requests++; throw new Error("Unexpected request"); };
    try {
        const {ready} = await import("../domain_guard/static/app.mjs?static-test");
        await ready;
        assert.equal(get("scan-button").disabled, true);
        await get("scan-form").handlers.submit({preventDefault() {}});
        get("demo-button").handlers.click();
        assert.equal(requests, 0);
        assert.equal(get("result-kind").textContent, "Example report (not a live scan)");
        assert.equal(get("results").hidden, false);
        get("filter-review").handlers.click();
        assert.equal(get("filter-review").attributes["aria-pressed"], "true");
        assert.match(get("filter-status").textContent, /warnings or failures/);
        assert.equal(get("theme-toggle").handlers.click, undefined);
    } finally { globalThis.fetch = originalFetch; restore(); }
});

test("local workflow submits a normalized hostname and uses private bearer access", async () => {
    const get = fixture();
    const originalFetch = globalThis.fetch;
    globalThis.location = {protocol: "http:", hostname: "127.0.0.1"};
    const requests = [];
    globalThis.fetch = async (url, options) => {
        requests.push({url, options});
        if(url === "/api/scans") {
            assert.equal(get("scan-button").attributes["data-state"], "busy");
            assert.equal(get("scan-button").disabled, true);
            assert.equal(get("domain").readOnly, true);
        }
        const data = url === "/api/capabilities" ? {live_scans: true} : url === "/api/scans" ? {id: "test-id", access_token: "test-token"} : {status: "complete", result: {domain: "example.com", status: "complete", checks: {https: {status: "pass"}}}};
        return {ok: true, status: 200, json: async () => data};
    };
    try {
        const {ready} = await import("../domain_guard/static/app.mjs?local-test");
        await ready;
        assert.equal(get("scan-button").disabled, false);
        get("domain").value = " HTTP://EXAMPLE.COM/path?local=1#fragment ";
        await get("scan-form").handlers.submit({preventDefault() {}});
        assert.equal(get("domain").value, "example.com");
        assert.deepEqual(requests.map(item => item.url), ["/api/capabilities", "/api/scans", "/api/scans/test-id"]);
        assert.deepEqual(JSON.parse(requests[1].options.body), {domain: "example.com"});
        assert.equal(requests[2].options.headers.Authorization, "Bearer test-token");
        assert.equal(get("result-kind").textContent, "Local scan result");
        assert.equal(get("scan-button").attributes["data-state"], "done");
        assert.match(get("scan-button").textContent, /✓/);
        assert.equal(get("domain").readOnly, false);
        assert.equal(get("scan-button").disabled, false);
    } finally { globalThis.fetch = originalFetch; restore(); }
});

test("website uses one dark theme and local Geist typography", () => {
    const html = readFileSync(new URL("../domain_guard/static/index.html", import.meta.url), "utf8");
    const css = readFileSync(new URL("../domain_guard/static/styles.css", import.meta.url), "utf8");
    assert.match(html, /name="color-scheme" content="dark"/);
    assert.doesNotMatch(html, /theme-toggle|theme-text/);
    assert.doesNotMatch(css, /data-theme|prefers-color-scheme|ui-monospace/);
    assert.match(css, /font-family:Geist/);
    assert.match(css, /--paper:#111111/);
    assert.match(css, /--signal:#C9EF35/);
    assert.match(css, /--pink:#ff2e93/);
});

test("hosted browser DNS mode submits to resolver only on explicit action", async () => {
    const get = fixture();
    const originalFetch = globalThis.fetch;
    globalThis.location = {protocol: "https:", hostname: "demo.example.com"};
    const requests = [];
    globalThis.fetch = async (url, options) => {
        requests.push({url, options});
        const target = new URL(url);
        assert.equal(target.origin, "https://dns.google");
        return new Response(JSON.stringify({Status: 0, TC: false, Question: [{name: target.searchParams.get("name") + ".", type: Number(target.searchParams.get("type"))}]}));
    };
    try {
        const {ready} = await import("../domain_guard/static/app.mjs?hosted-dns-test");
        await ready;
        assert.equal(get("scan-button").disabled, false);
        assert.equal(get("resolver-notice").hidden, false);
        assert.equal(requests.length, 0);
        get("domain").value = "https://user@example.com/";
        await get("scan-form").handlers.submit({preventDefault() {}});
        assert.match(get("domain-error").textContent, /domain or a full HTTP or HTTPS URL/);
        assert.equal(requests.length, 0);
        const pasted = "  https://EXAMPLE.COM/search?q=keep-private#fragment  ";
        get("domain").value = pasted;
        get("domain").handlers.input();
        assert.equal(get("domain").value, pasted);
        assert.equal(requests.length, 0);
        await get("scan-form").handlers.submit({preventDefault() {}});
        assert.equal(get("domain").value, "example.com");
        assert.equal(get("domain-error").textContent, "");
        assert.equal(requests.length, 10);
        const queriedNames = requests.map(({url}) => new URL(url).searchParams.get("name"));
        assert.deepEqual([...new Set(queriedNames)].sort(), [
            "_dmarc.example.com", "_mta-sts.example.com", "_smtp._tls.example.com", "example.com",
        ]);
        assert.equal(get("result-kind").textContent, "Live DNS and email observations");
        assert.match(get("result-subtitle").textContent, /were not assessed/);
        assert.match(get("report-brief-text").textContent, /4 checks were outside the assessment scope/);
        assert.equal(get("summary-grid").children[2].children[0].textContent, "Checks attempted");
        assert.equal(get("summary-grid").children[2].children[1].textContent, "11");
        assert.equal(get("scan-button").disabled, false);
        assert.equal(get("domain").readOnly, false);
        await get("scan-form").handlers.submit({preventDefault() {}});
        assert.equal(requests.length, 10);
    } finally { globalThis.fetch = originalFetch; restore(); }
});

test("protected preview merges its allowed-domain hosted probe with DNS observations", async () => {
    const get = fixture();
    const originalFetch = globalThis.fetch;
    const domain = "domainguard-check.vercel.app";
    globalThis.location = {protocol: "https:", hostname: "preview-123.vercel.app"};
    const requests = [];
    globalThis.fetch = async (url, options) => {
        requests.push(url);
        if(url === "/api/hosted-pilot") {
            if(options.method === "GET") return new Response(null, {status: 204, headers: {"X-DomainGuard-Hosted": "enabled"}});
            assert.deepEqual(JSON.parse(options.body), {domain});
            return new Response(JSON.stringify({domain, scope: "hosted-web-probe", schema_version: 1, status: "complete", addresses: ["1.1.1.1"], records: {}, checks: {https: {status: "pass", status_code: 200}, tls: {status: "pass", days_remaining: 40}, headers: {status: "info"}, redirects: {status: "info"}}}));
        }
        const target = new URL(url);
        return new Response(JSON.stringify({Status: 0, TC: false, Question: [{name: target.searchParams.get("name") + ".", type: Number(target.searchParams.get("type"))}]}));
    };
    try {
        const {ready} = await import("../domain_guard/static/app.mjs?hosted-pilot-flow-test");
        await ready;
        get("domain").value = domain;
        await get("scan-form").handlers.submit({preventDefault() {}});
        assert.equal(requests.length, 12);
        assert.deepEqual(requests.slice(-2), ["/api/hosted-pilot", "/api/hosted-pilot"]);
        assert.equal(get("result-kind").textContent, "DNS and website observations");
        assert.equal(get("summary-grid").children[2].children[1].textContent, "15");
        assert.match(get("scan-status").textContent, /DNS and website observations ready/);
    } finally { globalThis.fetch = originalFetch; restore(); }
});

for(const failureStage of ["GET", "POST"]) {
    test(`hosted ${failureStage} failure keeps the DNS report and skipped website checks`, async () => {
        const get = fixture();
        const originalFetch = globalThis.fetch;
        const domain = "domainguard-check.vercel.app";
        const address = "192.0.2.10";
        globalThis.location = {protocol: "https:", hostname: "preview-456.vercel.app"};
        const hostedMethods = [];
        globalThis.fetch = async (url, options) => {
            if(url === "/api/hosted-pilot") {
                hostedMethods.push(options.method);
                if(options.method === "GET" && failureStage === "POST") {
                    return new Response(null, {status: 204, headers: {"X-DomainGuard-Hosted": "enabled"}});
                }
                return new Response("", {status: 503});
            }
            const target = new URL(url);
            const name = target.searchParams.get("name") + ".";
            const type = Number(target.searchParams.get("type"));
            const answers = type === 1 ? [{name, type, data: address}] : [];
            return Response.json({Status: 0, TC: false, Question: [{name, type}], Answer: answers});
        };
        try {
            const {ready} = await import(`../domain_guard/static/app.mjs?hosted-pilot-denied-${failureStage}`);
            await ready;
            get("domain").value = domain;
            await get("scan-form").handlers.submit({preventDefault() {}});
            assert.deepEqual(hostedMethods, failureStage === "GET" ? ["GET"] : ["GET", "POST"]);
            assert.equal(get("result-kind").textContent, "Live DNS and email observations");
            const dnsGroup = get("result-groups").children.find(group => group.children[0].textContent === "DNS records");
            const ipv4 = dnsGroup.children.find(row => row.children[0]?.textContent === "IPv4 addresses (A)");
            const details = ipv4.children[1].children.find(element => element.className === "technical");
            assert.equal(details.children[1].children[0].textContent, address);
            assert.match(get("result-subtitle").textContent, /were not assessed/);
            assert.match(get("scan-status").textContent, /Website checks were unavailable or not attempted/);
        } finally { globalThis.fetch = originalFetch; restore(); }
    });
}

test("another domain in protected preview receives DNS-only results", async () => {
    const get = fixture();
    const originalFetch = globalThis.fetch;
    globalThis.location = {protocol: "https:", hostname: "preview-789.vercel.app"};
    let dnsRequests = 0;
    globalThis.fetch = async url => {
        if(url === "/api/hosted-pilot") throw new Error("Unauthorized hosted request");
        dnsRequests++;
        const target = new URL(url);
        return new Response(JSON.stringify({Status: 0, TC: false, Question: [{name: target.searchParams.get("name") + ".", type: Number(target.searchParams.get("type"))}]}));
    };
    try {
        const {ready} = await import("../domain_guard/static/app.mjs?other-preview-domain-test");
        await ready;
        get("domain").value = "other.example.com";
        await get("scan-form").handlers.submit({preventDefault() {}});
        assert.equal(dnsRequests, 10);
        assert.equal(get("result-kind").textContent, "Live DNS and email observations");
        assert.match(get("scan-status").textContent, /Website checks were unavailable or not attempted/);
    } finally { globalThis.fetch = originalFetch; restore(); }
});

test("public website combines another domain with hosted worker observations", async () => {
    const get=fixture();
    const previous=globalThis.fetch;
    const domain="owner-approved.org";
    globalThis.location={protocol:"https:",hostname:"domainguard-check.vercel.app"};
    const requests=[];
    globalThis.fetch=async (url,options) => {
        requests.push(url);
        if(url==="/api/hosted-pilot") {
            if(options.method === "GET") return new Response(null, {status: 204, headers: {"X-DomainGuard-Hosted": "enabled"}});
            assert.deepEqual(JSON.parse(options.body),{domain});
            return new Response(JSON.stringify({domain,scope:"hosted-web-probe",schema_version:1,status:"complete",addresses:["1.1.1.1"],records:{},checks:{https:{status:"pass",status_code:200},tls:{status:"pass",days_remaining:30},headers:{status:"info"},redirects:{status:"info"}}}));
        }
        const target=new URL(url);
        assert.equal(target.hostname,"dns.google");
        return new Response(JSON.stringify({Status:0,TC:false,Question:[{name:target.searchParams.get("name")+".",type:Number(target.searchParams.get("type"))}]}));
    };
    try {
        const {ready}=await import("../domain_guard/static/app.mjs?public-hosted-flow-test");
        await ready;
        get("domain").value=domain;
        await get("scan-form").handlers.submit({preventDefault() {}});
        assert.equal(requests.length,12);
        assert.equal(get("result-kind").textContent,"DNS and website observations");
        assert.match(get("scan-status").textContent,/DNS and website observations ready/);
        assert.equal(get("scan-button").disabled,false);
    } finally {globalThis.fetch=previous;restore();}
});

const production = "https://domainguard-check.vercel.app/";
const view = {type: "pageview", url: production};

function consentFixture(get = fixture(), href = production, referrer = "", path = "/fixture/script.js") {
    const scripts = [];
    const doc = globalThis.document;
    doc.referrer = referrer;
    doc.head = {append(script) {
        scripts.push(script);
        script.remove = () => { script.removed = true; };
    }};
    const page = {document: doc, location: {href}, addEventListener(name, fn) { this[name] = fn; }};
    page.top = page;
    const panel = get("analytics-choice");
    panel.hidden = true;
    offerAnalytics(page, path);
    return {
        page, panel, scripts,
        allow: (isTrusted = true) => get("analytics-allow").handlers.click({isTrusted}),
        decline: () => get("analytics-decline").handlers.click(),
        send(event) {
            const [command, filter] = page.vaq[0];
            assert.equal(command, "beforeSend");
            return filter(event);
        }
    };
}

test("analytics stays off by default and rejects other environments and unsafe inputs", t => {
    t.after(restore);
    const html = readFileSync(new URL("../domain_guard/static/index.html", import.meta.url), "utf8");
    const get = fixture();
    const page = {location: {href: production}, document: globalThis.document};
    page.top = page;
    page.document.referrer = "";
    get("analytics-choice").hidden = true;
    offerAnalytics(page);
    assert.equal(get("analytics-choice").hidden, true);
    assert.match(html, /id="analytics-choice"[^>]* hidden/);
    assert.doesNotMatch(html, /script\.js|window\.va/);
    for(const url of ["http://127.0.0.1/", "https://preview.vercel.app/", "http://domainguard-check.vercel.app/",
        production + "private", production + "?secret", production + "#secret", production.replace(".app/", ".app.evil.test/")]) {
        assert.equal(consentFixture(undefined, url).panel.hidden, true);
    }
    assert.equal(consentFixture(undefined, production, "https://example.com/private").panel.hidden, true);
    for(const path of [null, "", "//example.com/script.js", "/../script.js", "/a/script.js?secret"]) {
        assert.equal(consentFixture(undefined, production, "", path).panel.hidden, true);
    }
});

test("refusal and synthetic clicks never queue analytics or insert scripts", t => {
    t.after(restore);
    const tab = consentFixture();
    assert.equal(tab.panel.hidden, false);
    tab.allow(false);
    tab.decline();
    tab.allow();
    assert.deepEqual(tab.scripts, []);
    assert.equal(tab.page.vaq, undefined);
});

test("one consent allows one canonical page view with no extra fields, independently per tab", t => {
    t.after(restore);
    const first = consentFixture();
    const second = consentFixture();
    first.allow();
    first.allow();
    assert.equal(first.scripts.length, 1);
    assert.equal(first.scripts[0].src, "/fixture/script.js");
    assert.equal(first.scripts[0].referrerPolicy, "no-referrer");
    assert.equal(second.scripts.length, 0);
    for(const event of [undefined, {}, {type: "event", url: production}, {...view, url: production + "?domain"},
        {...view, url: production + "#report"}, {...view, url: "https://another.test/"}]) {
        assert.equal(first.send(event), null);
    }
    assert.deepEqual(first.send({...view, domain: "private.example", results: ["sensitive"]}), view);
    assert.equal(first.send(view), null);
    second.allow();
    first.decline();
    assert.deepEqual(second.send(view), view);
});

test("navigation, page suspension and withdrawal close the gate even for a late script", t => {
    t.after(restore);
    const moved = consentFixture();
    moved.page.location.href += "?private";
    moved.allow();
    assert.equal(moved.scripts.length, 0);
    for(const stop of [tab => tab.decline(), tab => tab.page.pagehide(), tab => { tab.page.location.href += "#private"; }]) {
        const tab = consentFixture();
        tab.allow();
        stop(tab);
        assert.equal(tab.send(view), null);
    }
});

for(const choice of ["decline", "withdraw", "error", "allow"]) {
    test(`DNS checks remain independent of analytics choice: ${choice}`, async t => {
        const get = fixture();
        const tab = consentFixture(get);
        globalThis.location = new URL(production);
        const original = globalThis.fetch;
        t.after(() => { globalThis.fetch = original; restore(); });
        let queries = 0;
        globalThis.fetch = async url => {
            if(url === "/api/hosted-pilot") return new Response(null, {status: 503});
            const target = new URL(url);
            assert.equal(target.origin, "https://dns.google");
            queries++;
            const name = target.searchParams.get("name") + ".";
            const type = Number(target.searchParams.get("type"));
            return Response.json({Status: 0, TC: false, Question: [{name, type}]});
        };
        const {ready} = await import(`../domain_guard/static/app.mjs?consent-${choice}`);
        await ready;
        get("domain").value = "https://example.com/?private#secret";
        if(choice === "decline") tab.decline();
        else tab.allow();
        const pending = get("scan-form").handlers.submit({preventDefault() {}});
        if(choice === "withdraw") tab.decline();
        if(choice === "error") tab.scripts[0].handlers.error();
        await pending;
        assert.equal(queries, 10);
        assert.equal(get("result-kind").textContent, "Live DNS and email observations");
        assert.equal(get("domain").value, "example.com");
        if(choice === "decline") assert.equal(tab.scripts.length, 0);
        else assert.deepEqual(tab.send(view), choice === "allow" ? view : null);
    });
}
