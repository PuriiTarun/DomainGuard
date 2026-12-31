// Independent from scanner admission, quota storage and identity processing.
import { events } from "../usage.mjs";

const host = "domainguard-check.vercel.app";

export function configured(env) {
    return env.VERCEL_ENV === "production" && env.DOMAIN_GUARD_USAGE === "1" &&
        env.USAGE_ACL_VERIFIED === "1" && /^https:\/\/[a-z0-9-]+\.upstash\.io$/.test(env.USAGE_URL) &&
        /^[!-~]{16,2048}$/.test(env.USAGE_WRITE_TOKEN ?? "");
}

export async function collect(request, env, transport = fetch, now = new Date()) {
    if(!configured(env)) return 404;
    const headers = request.headers;
    const event = headers["x-usage"];
    if(request.url !== "/api/usage" || request.method !== "POST" ||
        headers.host !== host || headers.origin !== "https://" + host ||
        headers["sec-fetch-site"] !== "same-origin" || headers["content-length"] !== "0" ||
        headers["transfer-encoding"] || headers.authorization || headers.cookie || !events.includes(event)) {
        return 400;
    }
    const day = now.toISOString().slice(0, 10);
    const key = "dg:usage:v1:" + day;
    const expiry = Date.parse(day) / 1000 + 90 * 86400;
    try {
        const response = await transport(env.USAGE_URL + "/multi-exec", {
            method: "POST", redirect: "error", signal: AbortSignal.timeout(1500),
            headers: {Authorization: "Bearer " + env.USAGE_WRITE_TOKEN, "Content-Type": "application/json"},
            body: JSON.stringify([["HINCRBY", key, event, 1], ["EXPIREAT", key, expiry]])
        });
        if(!response.ok) return 503;
        const [increment, expiration] = await response.json();
        if(!Number.isSafeInteger(increment.result) || increment.result < 1 || expiration.result !== 1) return 503;
        return 204;
    } catch {
        return 503;
    }
}

export default async function usage(request, response) {
    response.setHeader("Cache-Control", "no-store");
    response.statusCode = await collect(request, process.env);
    response.end();
}
