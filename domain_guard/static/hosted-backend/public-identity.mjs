import { createHmac } from "node:crypto";
import { isIP } from "node:net";

function network(value) {
    if(typeof value !== "string" || value.length > 45 || value.includes("%")) return null;
    const family = isIP(value);
    if(family === 4) return "ipv4:" + value;
    if(family !== 6) return null;

    const canonical = new URL("http://[" + value + "]/").hostname.slice(1,-1);
    const [prefix, suffix] = canonical.split("::");
    const left = prefix ? prefix.split(":") : [];
    const right = suffix ? suffix.split(":") : [];
    const words = [...left, ...Array(8-left.length-right.length).fill("0"), ...right];
    if(words.slice(0,5).every(word => word === "0") && words[5] === "ffff") {
        const high = Number.parseInt(words[6],16), low = Number.parseInt(words[7],16);
        return "ipv4:" + [high >> 8, high & 255, low >> 8, low & 255].join(".");
    }
    return "ipv6:" + words.slice(0,4).join(":") + "::/64";
}

export function publicQuotaIdentity(headers, env, month) {
    // This operator gate must stay unset until direct ingress has been verified in staging.
    if(env.VERCEL !== "1" || env.DOMAIN_GUARD_INGRESS_VERIFIED !== "1") return null;
    const secret = env.DOMAIN_GUARD_QUOTA_HMAC_KEY;
    if(typeof secret !== "string" || !/^[0-9a-fA-F]{64}$/.test(secret)) return null;
    const source = network(headers["x-vercel-forwarded-for"]);
    if(!source) return null;
    const key = Buffer.from(secret,"hex");
    const digest = input => createHmac("sha256",key).update(input).digest("hex").slice(0,32);
    return {month, bucket:digest("bucket:" + month + ":" + source), keyTag:digest("key:" + month)};
}
