import { normalizeDomain } from "./input.mjs";

export const PUBLIC_HOST = "domainguard-check.vercel.app";
const CHECKS = ["https", "tls", "headers", "redirects"];
const STATES = new Set(["pass", "fail", "info", "warning", "unavailable", "incomplete"]);

export function canRequestHosted(domain, site) {
    if(site.protocol !== "https:" || !site.hostname.endsWith(".vercel.app")) return false;
    if(domain === null) return site.hostname !== PUBLIC_HOST;
    return Boolean(normalizeDomain(domain));
}

export function mergeHosted(dns, probe) {
    if(normalizeDomain(dns?.domain) !== dns?.domain || probe?.domain !== dns.domain ||
       probe?.scope !== "hosted-web-probe" || probe?.schema_version !== 1 ||
       !["complete", "incomplete"].includes(probe?.status) || !Array.isArray(probe?.addresses) ||
       probe.addresses.length !== 1 || !probe.checks || typeof probe.checks !== "object" ||
       Object.keys(probe.checks).sort().join(",") !== CHECKS.slice().sort().join(",") ||
       CHECKS.some(key => !STATES.has(probe.checks[key]?.status))) {
        throw new Error("Invalid hosted probe result");
    }
    return {
        ...dns, scope: "hosted-combined", status: dns.status === "complete" && probe.status === "complete" ? "complete" : "incomplete",
        addresses: probe.addresses.slice(), checks: {...dns.checks, ...probe.checks},
        sources: {dns: "Google Public DNS", website: "isolated hosted website probe"}
    };
}

export async function requestHosted(domain, signal, request = fetch) {
    const transport = {
        mode: "same-origin", credentials: "same-origin", cache: "no-store",
        redirect: "error", referrerPolicy: "no-referrer"
    };
    const capabilitySignal = AbortSignal.any([signal, AbortSignal.timeout(3000)]);
    let capability;
    try {
        capability = await request("/api/hosted-pilot", {...transport, method: "GET", signal: capabilitySignal});
    } catch {
        signal.throwIfAborted();
        throw new Error("Hosted website checks unavailable");
    }
    signal.throwIfAborted();
    if(capability.status !== 204 || capability.headers.get("X-DomainGuard-Hosted") !== "enabled") {
        if(capability.body) await capability.body.cancel().catch(() => {});
        throw new Error("Hosted website checks unavailable");
    }
    if(globalThis.location?.hostname !== PUBLIC_HOST) {
        const pilot = capability.headers.get("X-DomainGuard-Pilot");
        if(!pilot || normalizeDomain(pilot) !== pilot || (domain !== null && domain !== pilot)) {
            throw new Error("Pilot domain unavailable");
        }
        // The standalone pilot button supplies no visitor input.
        domain = pilot;
    }
    const response = await request("/api/hosted-pilot", {
        ...transport,
        method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({domain}),
        signal: AbortSignal.any([signal, AbortSignal.timeout(40000)])
    });
    if(!response.ok) throw new Error("Hosted website checks unavailable");
    if(!response.body) throw new Error("Empty hosted probe response");
    const reader = response.body.getReader();
    const decoder = new TextDecoder("utf-8", {fatal: true});
    let size = 0, content = "";
    try {
        while(true) {
            const {done, value} = await reader.read();
            if(done) break;
            size += value.byteLength;
            if(size > 16384) throw new Error("Hosted probe response too large");
            content += decoder.decode(value, {stream: true});
        }
        return JSON.parse(content + decoder.decode());
    } finally {
        await reader.cancel().catch(() => {});
        reader.releaseLock();
    }
}
