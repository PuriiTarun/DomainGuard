// Analytics has its own admission counters. No scanner identity, quota or credentials.
import { events } from "../usage.mjs";

const host = "domainguard-check.vercel.app";
const minuteLimit = 30;
const dayLimit = 1000;

export function configured(env) {
    return env.VERCEL_ENV === "production" && env.DOMAIN_GUARD_USAGE === "1" &&
        env.USAGE_ACL_VERIFIED === "1" && env.USAGE_EDGE_VERIFIED === "1" &&
        /^https:\/\/[a-z0-9-]+\.upstash\.io$/.test(env.USAGE_URL) &&
        /^[!-~]{16,2048}$/.test(env.USAGE_WRITE_TOKEN ?? "");
}

function accepts(request) {
    const headers = request.headers;
    return request.url === "/api/usage" && request.method === "POST" &&
        headers.host === host && headers.origin === "https://" + host &&
        headers["sec-fetch-site"] === "same-origin" && headers["sec-fetch-mode"] === "same-origin" &&
        headers["sec-fetch-dest"] === "empty" && headers["content-length"] === "0" &&
        !["transfer-encoding", "content-type", "authorization", "cookie", "referer"].some(name => name in headers) &&
        events.includes(headers["x-usage"]);
}

async function increment(env, transport, signal, commands) {
    const response = await transport(env.USAGE_URL + "/multi-exec", {
        method: "POST", redirect: "error", signal,
        headers: {Authorization: "Bearer " + env.USAGE_WRITE_TOKEN, "Content-Type": "application/json"},
        body: JSON.stringify(commands)
    });
    if(!response.ok) throw new Error("Counter service unavailable");
    const replies = await response.json();
    if(!Array.isArray(replies) || replies.length !== commands.length) throw new Error("Missing counter replies");
    for(const [index, reply] of replies.entries()) {
        const value = reply?.result;
        if(reply?.error || !Number.isSafeInteger(value) || value < 1) throw new Error("Invalid counter reply");
        if(commands[index][0] === "EXPIREAT" && value !== 1) throw new Error("Expiry failed");
    }
    return replies;
}

// Cut off bursts before network I/O on each warm instance. Redis enforces the shared limits.
export function createCollector() {
    let currentMinute;
    let attempts = 0;
    let exhaustedDay;
    return async function collect(request, env, transport = fetch, now = new Date()) {
        if(!configured(env)) return 404;
        if(!accepts(request)) return 400;
        const event = request.headers["x-usage"];
        const day = now.toISOString().slice(0, 10);
        const minute = Math.floor(now.getTime() / 60000);
        if(currentMinute !== minute) {
            currentMinute = minute;
            attempts = 0;
        }
        if(exhaustedDay === day || attempts >= minuteLimit) return 429;
        attempts++;
        const minuteKey = "dg:limits:v1:m:" + minute;
        const dayKey = "dg:limits:v1:d:" + day;
        const midnight = Date.parse(day) / 1000;
        try {
            // Reserve before writing. Never refund or retry ambiguous operations.
            const signal = AbortSignal.timeout(1500);
            const [burst, , daily] = await increment(env, transport, signal, [
                ["HINCRBY", minuteKey, "attempts", 1], ["EXPIREAT", minuteKey, (minute + 1) * 60 + 60],
                ["HINCRBY", dayKey, "attempts", 1], ["EXPIREAT", dayKey, midnight + 86400 + 60]
            ]);
            if(daily.result >= dayLimit) exhaustedDay = day;
            if(burst.result >= minuteLimit && currentMinute === minute) attempts = minuteLimit;
            if(burst.result > minuteLimit || daily.result > dayLimit) return 429;
            const key = "dg:usage:v1:" + day;
            await increment(env, transport, signal, [
                ["HINCRBY", key, event, 1], ["EXPIREAT", key, midnight + 90 * 86400]
            ]);
            return 204;
        } catch {
            return 503;
        }
    };
}

export const collect = createCollector();

export default async function usage(request, response) {
    response.setHeader("Cache-Control", "no-store");
    response.statusCode = await collect(request, process.env);
    response.end();
}
