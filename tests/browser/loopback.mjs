import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {mkdtemp, readFile, rm} from "node:fs/promises";
import {once} from "node:events";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {setTimeout as delay} from "node:timers/promises";

const [browserPath, origin] = process.argv.slice(2);
const profile = await mkdtemp(join(tmpdir(), "domainguard-browser-"));
let browser;
let socket;

async function waitFor(description, check, timeoutMs = 8000) {
    const deadline = Date.now() + timeoutMs;
    do {
        const result = await check();
        if(result) return result;
        await delay(100);
    } while(Date.now() < deadline);
    assert.fail(`Timed out waiting for ${description}`);
}

async function readIfPresent(path) {
    try { return await readFile(path, "utf8"); }
    catch(error) { if(error.code !== "ENOENT") throw error; return null; }
}

try {
    const flags = [
        "--headless", "--disable-background-networking", "--no-first-run", "--no-default-browser-check",
        "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
        "--remote-debugging-port=0", `--user-data-dir=${profile}`
    ];
    // GitHub-hosted runners may not permit Chrome's process sandbox or shared-memory setup.
    // Restrict these flags to CI; keep the browser sandbox enabled for local runs.
    if(process.env.GITHUB_ACTIONS === "true") flags.push("--no-sandbox", "--disable-dev-shm-usage");
    flags.push("about:blank");
    browser = spawn(browserPath, flags, {stdio: ["ignore", "ignore", "pipe"], windowsHide: true});
    let browserErrors = "";
    browser.stderr.setEncoding("utf8");
    browser.stderr.on("data", chunk => {
        browserErrors = (browserErrors + chunk).slice(-8192);
    });
    await once(browser, "spawn");
    let debuggerPort;
    try {
        debuggerPort = await waitFor("browser debugger", async () => {
            if(browser.exitCode !== null || browser.signalCode !== null) {
                throw new Error(`Chrome exited before debugger startup (code=${browser.exitCode}, signal=${browser.signalCode}).\n${browserErrors}`);
            }
            return readIfPresent(join(profile, "DevToolsActivePort"));
        }, 15000);
    } catch(error) {
        throw new Error(`${error.message}\nChrome stderr:\n${browserErrors || "(no stderr captured)"}`, {cause: error});
    }
    const [port] = debuggerPort.split("\n");
    const tabs = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    socket = new WebSocket(tabs.find(tab => tab.type === "page").webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
        socket.addEventListener("open", resolve, {once: true});
        socket.addEventListener("error", reject, {once: true});
    });

    let commandId = 0;
    const pending = new Map();
    const responses = [];
    const exceptions = [];
    const requests = new Map();
    const downloads = new Set();
    let cancelledResponse;
    socket.addEventListener("message", ({data}) => {
        const event = JSON.parse(data);
        if(event.id) {
            const reply = pending.get(event.id);
            if(reply) {
                pending.delete(event.id);
                event.error ? reply.reject(new Error(event.error.message)) : reply.resolve(event.result);
            }
        } else if(event.method === "Network.responseReceived") {
            responses.push(event.params.response);
            if(requests.get(event.params.requestId) === "DELETE") cancelledResponse = event.params.response;
        } else if(event.method === "Runtime.exceptionThrown") {
            exceptions.push(event.params.exceptionDetails.text);
        } else if(event.method === "Network.requestWillBeSent") {
            requests.set(event.params.requestId, event.params.request.method);
        } else if(event.method === "Page.downloadWillBegin") {
            downloads.add(event.params.suggestedFilename);
        } else if(event.method === "Fetch.requestPaused") {
            const {requestId, request} = event.params;
            if(request.url.startsWith(origin) || request.url.startsWith("blob:" + origin)) {
                void command("Fetch.continueRequest", {requestId});
            } else {
                void command("Fetch.failRequest", {requestId, errorReason: "BlockedByClient"});
            }
        }
    });
    function command(method, params) {
        const id = ++commandId;
        const response = new Promise((resolve, reject) => pending.set(id, {resolve, reject}));
        socket.send(JSON.stringify({id, method, params}));
        return response;
    }
    async function evaluate(expression) {
        const {result, exceptionDetails} = await command("Runtime.evaluate", {
            expression, returnByValue: true, awaitPromise: true
        });
        assert.equal(exceptionDetails, undefined, "Browser expression failed");
        return result.value;
    }
    const click = id => evaluate(`document.getElementById("${id}").click()`);
    const submit = domain => evaluate(`document.getElementById("domain").value = ${JSON.stringify(domain)};
        document.getElementById("scan-form").requestSubmit();`);

    await command("Page.enable");
    await command("Network.enable");
    await command("Runtime.enable");
    await command("Fetch.enable", {patterns: [{urlPattern: "*"}]});
    await command("Page.setDownloadBehavior", {behavior: "allow", downloadPath: profile});
    await command("Page.navigate", {url: origin});
    await waitFor("local capability and app startup", () => evaluate(
        'document.getElementById("mode-label")?.textContent === "Local scans enabled"'));
    const module = responses.find(response => response.url === origin + "hosted-report.mjs");
    assert.equal(module?.status, 200);
    assert.equal(module?.mimeType, "text/javascript");
    assert.equal(module?.headers["X-Content-Type-Options"], "nosniff");
    assert.match(module?.headers["Content-Security-Policy"], /script-src 'self'/);
    assert.equal(await evaluate('fetch("/.env.local").then(response => response.status)'), 404);

    await click("demo-button");
    assert.match(await evaluate('document.getElementById("result-kind").textContent'), /Example report/);
    await submit(" HTTPS://EXAMPLE.COM/search?q=test#section ");
    await waitFor("rendered scan", () => evaluate(
        'document.getElementById("result-kind").textContent === "Local scan result" && document.getElementById("results-title").textContent === "example.com"'));
    assert.equal(await evaluate('document.getElementById("domain").value'), "example.com");
    const reportResponse = responses.find(response => response.status === 200 && response.url.includes("/api/scans/"));
    assert.ok(reportResponse, "Browser did not retrieve the token-protected result");
    assert.equal(await evaluate(`fetch(${JSON.stringify(reportResponse.url)}).then(response => response.status)`), 404);

    await click("download-json");
    await click("download-plan");
    await waitFor("both downloads", () => downloads.size === 2);
    const json = await waitFor("JSON export", () => readIfPresent(join(profile, "example.com-report-by-domainguard.json")));
    const html = await waitFor("HTML export", () => readIfPresent(join(profile, "example.com-action-plan-by-domainguard.html")));
    assert.equal(JSON.parse(json).source, "local-scan");
    assert.match(html, /Content-Security-Policy/);

    await submit("cancel-example.com");
    await waitFor("second job queued", () => evaluate('document.getElementById("scan-button").textContent === "Waiting in queue"'));
    await click("cancel-scan");
    const cancelled = await waitFor("authenticated cancellation response", () => cancelledResponse);
    assert.equal(cancelled.status, 200);
    assert.deepEqual(exceptions, []);
} finally {
    if(socket) socket.close();
    if(browser && browser.exitCode === null && browser.signalCode === null) {
        const exited = once(browser, "exit");
        browser.kill();
        await exited;
    }
    await rm(profile, {recursive: true, force: true, maxRetries: 5, retryDelay: 100});
}
