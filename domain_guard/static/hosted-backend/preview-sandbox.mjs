// All staging creators share this persistent budget, separate from scan admission.
import { randomUUID } from "node:crypto";
import { GatewayError } from "./gateway.mjs";
import { quotaEndpoint } from "./quota.mjs";

const KEY = "domainguard:staging:sandbox-remaining:v1";
// The hash tag puts both keys in the counter's Redis Cluster slot.
const LEASE = `{${KEY}}:lease`;
const TRANSITION = `
if redis.call("PTTL", KEYS[1]) ~= -1 or redis.call("PTTL", KEYS[2]) ~= -1 then return 0 end
local owner = redis.call("HGET", KEYS[2], "owner")
local attempt = ARGV[2]
if not attempt or #attempt ~= 32 or not string.match(attempt, "^[a-f0-9]+$") then return 0 end
if ARGV[1] == "release" then
    if owner ~= attempt then return 0 end
    redis.call("HSET", KEYS[2], "owner", "idle")
    return 1
end
if ARGV[1] ~= "acquire" or owner ~= "idle" then return 0 end
local remaining = redis.call("GET", KEYS[1])
if not remaining or not string.match(remaining, "^[1-4]$") then return 0 end
redis.call("DECR", KEYS[1])
redis.call("HSET", KEYS[2], "owner", attempt)
return 1
`;

export function previewBudget(env) {
    const token = env.DOMAIN_GUARD_BUDGET_TOKEN;
    const url = quotaEndpoint(env.DOMAIN_GUARD_STAGING_REDIS_URL, token);
    if(env.VERCEL_ENV !== "preview" || env.DOMAIN_GUARD_BUDGET_ACL_VERIFIED !== "1" ||
       !url || url !== quotaEndpoint(env.UPSTASH_REDIS_REST_URL, env.DOMAIN_GUARD_QUOTA_TOKEN) ||
       token === env.DOMAIN_GUARD_QUOTA_TOKEN || token === env.UPSTASH_REDIS_REST_TOKEN) return null;
    return {url, token};
}

async function transition(budget, request, action, attempt) {
    const response = await request(budget.url, {
        method: "POST", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(3000),
        headers: {Authorization: "Bearer " + budget.token, "Content-Type": "application/json"},
        body: JSON.stringify(["EVAL", TRANSITION, "2", KEY, LEASE, action, attempt])
    });
    if(response.status !== 200 || !response.body) throw new GatewayError(503, "Staging budget unavailable");
    // A successful EVAL has one integer result. Reject oversized or duplicate fields.
    let reply = "";
    for await(const chunk of response.body) {
        if(reply.length + chunk.length > 128) throw new GatewayError(503, "Invalid budget reply");
        reply += Buffer.from(chunk).toString("latin1");
    }
    if(!/^\s*\{\s*"result"\s*:\s*1\s*\}\s*$/.test(reply)) {
        throw new GatewayError(503, "Staging budget denied");
    }
}

// SDK 3.6.1 streams command output on POST. Only a broken stream needs the two GETs.
function allowedRequest(url, method, sent, sessionId) {
    const {origin, pathname, searchParams} = new URL(url);
    if(origin !== "https://vercel.com" || searchParams.getAll("wait").length > 1) return false;
    for(const key of searchParams.keys()) {
        if(key !== "teamId" && key !== "wait") return false;
    }
    if(!sent) return method === "POST" && pathname === "/api/v3/sandboxes" && !searchParams.has("wait");
    if(!sessionId || !/^[a-zA-Z0-9_-]+$/.test(sessionId)) return false;
    const base = `/api/v2/sandboxes/sessions/${sessionId}`;
    if(method === "POST" && !searchParams.has("wait")) {
        return pathname === base + "/fs/write" || pathname === base + "/cmd" || pathname === base + "/stop";
    }
    if(method !== "GET") return false;
    const command = /\/cmd\/[a-zA-Z0-9_-]+(\/logs)?$/.exec(pathname);
    if(!command || pathname !== base + command[0]) return false;
    return command[1] ? !searchParams.has("wait") : searchParams.get("wait") === "true";
}

export async function createPreviewSandbox(options, budget, create, request = fetch) {
    if(!budget) throw new GatewayError(503, "Missing staging budget");
    const attempt = randomUUID().replaceAll("-", "");
    // SDK 3.6.1 retries creation and can auto-resume stopped sessions.
    // After creation allow only operations on the original session.
    let sessionId;
    let sent = false;
    const transport = (url, init) => {
        if(!allowedRequest(url, init.method, sent, sessionId)) {
            throw new DOMException("Unapproved staging Sandbox request", "AbortError");
        }
        sent = true;
        return request(url, {...init, redirect: "error"});
    };
    await transition(budget, request, "acquire", attempt);
    // An ambiguous create or stop must leave the slot held for reconciliation.
    const instance = await create({...options, tags: {domainguardAttempt: attempt}, fetch: transport});
    sessionId = instance.currentSession().sessionId;
    return {
        writeFiles: (...args) => instance.writeFiles(...args),
        runCommand: (...args) => instance.runCommand(...args),
        async stop() {
            const stopped = await instance.stop();
            if(!sessionId || stopped?.id !== sessionId || stopped.status !== "stopped") {
                throw new GatewayError(503, "Staging stop unconfirmed");
            }
            await transition(budget, request, "release", attempt);
        }
    };
}
