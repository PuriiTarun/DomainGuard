import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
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
    return id => document.getElementById(id);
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

async function usageFlow(t, outcome) {
    const get = fixture();
    t.after(restore);
    const host = "domainguard-check.vercel.app";
    globalThis.location = {protocol: "https:", hostname: host, origin: "https://" + host};
    const choice = get("usage-choice");
    choice.parentElement = {hidden: true};
    const events = [];
    let dns = 0;
    let posts = 0;
    t.mock.method(globalThis, "fetch", async (url, options) => {
        if(url === "/api/usage") {
            events.push(options.headers["X-Usage"]);
            throw new Error("offline");
        }
        if(url === "/api/hosted-pilot") {
            if(options.method === "POST") posts++;
            if(outcome === "website" && options.method === "GET") {
                return new Response(null, {status: 204, headers: {"X-DomainGuard-Hosted": "enabled"}});
            }
            return new Response(null, {status: 404});
        }
        dns++;
        if(outcome === "partial") throw new Error("resolver unavailable");
        const params = new URL(url).searchParams;
        const question = {name: params.get("name") + ".", type: Number(params.get("type"))};
        return Response.json({Status: 0, TC: false, Question: [question]});
    });
    const {ready} = await import(`../domain_guard/static/app.mjs?usage=${outcome}`);
    await ready;
    await import("../domain_guard/static/usage.mjs");
    assert.equal(choice.parentElement.hidden, false);
    assert.deepEqual(events, []);
    choice.checked = true;
    choice.handlers.change();
    get("domain").value = "private.example.com";
    const submit = () => get("scan-form").handlers.submit({preventDefault() {}});
    await submit();
    await submit();
    assert.equal(dns, 10);
    assert.equal(posts, outcome === "website" ? 1 : 0);
    const expected = ["views", "dns_started", outcome === "partial" ? "dns_incomplete" : "dns_complete"];
    if(outcome === "website") expected.push("web_started");
    expected.push("web_unavailable");
    assert.deepEqual(events.filter(event => event !== "daily_browsers"), expected);
    assert.equal(get("result-kind").textContent, "Live DNS and email observations");
    assert.equal(get("scan-button").disabled, false);
}

test("telemetry outages preserve DNS when the website gate is closed", t => usageFlow(t, "disabled"));
test("resolver errors count as incomplete, never complete", t => usageFlow(t, "partial"));
test("only an enabled capability counts a website POST attempt", t => usageFlow(t, "website"));
