// Run with DOMAIN_GUARD_TEST_BROWSER set to Chrome. No external origins or Redis.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

const chrome = process.env.DOMAIN_GUARD_TEST_BROWSER;
assert.ok(chrome, "Set DOMAIN_GUARD_TEST_BROWSER to a Chromium executable");
const source = await readFile(new URL("../../domain_guard/static/usage.mjs", import.meta.url));
const profile = await mkdtemp(join(tmpdir(), "dg-usage-"));
const received = [];
const server = createServer((request, response) => {
    response.setHeader("Referrer-Policy", "no-referrer");
    if(request.url === "/usage.mjs") {
        response.setHeader("Content-Type", "text/javascript");
        response.end(source);
    } else if(request.url === "/?fixture=private") {
        response.setHeader("Content-Type", "text/html");
        response.end(`<p hidden><input type="checkbox"></p><script type="module">
            import { setupUsage } from "./usage.mjs";
            const choice = document.querySelector("input");
            setupUsage(choice);
            choice.click();
        </script>`);
    } else if(request.url === "/api/usage") {
        const entry = {headers: request.headers, method: request.method, bytes: 0};
        request.on("data", chunk => { entry.bytes += chunk.length; });
        request.on("end", () => {
            received.push(entry);
            response.writeHead(204).end();
            if(received.length === 2) server.emit("observed");
        });
    } else {
        response.writeHead(404).end();
    }
});

let browser;
try {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const origin = "http://127.0.0.1:" + server.address().port;
    browser = spawn(chrome, [
        "--headless", "--no-first-run", "--disable-background-networking", "--no-proxy-server",
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
        "--user-data-dir=" + profile, origin + "/?fixture=private"
    ], {stdio: "ignore", windowsHide: true});
    await Promise.race([
        once(server, "observed", {signal: AbortSignal.timeout(15000)}),
        once(browser, "exit").then(() => assert.fail("Chrome exited before the requests arrived"))
    ]);
    assert.deepEqual(received.map(entry => entry.headers["x-usage"]).sort(), ["daily_browsers", "views"]);
    for(const {method, headers, bytes} of received) {
        assert.equal(method, "POST");
        assert.equal(bytes, 0);
        assert.equal(headers.origin, origin);
        assert.equal(headers["sec-fetch-site"], "same-origin");
        assert.equal(headers["sec-fetch-mode"], "same-origin");
        assert.equal(headers["sec-fetch-dest"], "empty");
        assert.equal(headers["content-length"], "0");
        for(const name of ["referer", "cookie", "authorization", "transfer-encoding", "content-type"]) {
            assert.equal(headers[name], undefined, name);
        }
    }
    console.log("Both empty Chrome POSTs matched the usage contract on loopback.");
} finally {
    server.close();
    server.closeAllConnections();
    if(browser?.pid && browser.exitCode === null && browser.signalCode === null) {
        const stopped = once(browser, "exit");
        browser.kill();
        await stopped;
    }
    await rm(profile, {recursive: true, force: true, maxRetries: 5, retryDelay: 250});
}
