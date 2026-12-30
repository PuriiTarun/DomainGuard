import { runPilot, GatewayError, canonicalDomain } from "../hosted-backend/gateway.mjs";
import { createQuota, quotaEndpoint, utcWindows } from "../hosted-backend/quota.mjs";
import { createPreviewSandbox, previewBudget } from "../hosted-backend/preview-sandbox.mjs";
import { publicQuotaIdentity } from "../hosted-backend/public-identity.mjs";
import { lookupApproved } from "../hosted-backend/resolve.mjs";
import { EMBEDDED_WORKERS } from "../hosted-backend/embedded-workers.mjs";

const PUBLIC_HOST = "domainguard-check.vercel.app";
const PREVIEW_HOST = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.vercel\.app$/;

export function createHandler({loadFiles,quota=createQuota,lookup=lookupApproved,createSandbox,stagingFetch}={}) {
    const files = loadFiles ?? (async()=>EMBEDDED_WORKERS);
    const sandbox = createSandbox ?? (async options=>{
        const {Sandbox}=await import("@vercel/sandbox");
        return Sandbox.create(options);
    });
    return async function handler(req,res) {
        res.setHeader("Cache-Control","no-store");
        res.setHeader("X-Content-Type-Options","nosniff");
        res.setHeader("Content-Type","application/json; charset=utf-8");
        const publicMode = process.env.VERCEL_ENV === "production" && process.env.DOMAIN_GUARD_PUBLIC === "1";
        const previewMode = process.env.VERCEL_ENV === "preview" && process.env.DOMAIN_GUARD_PILOT === "1";
        if(!publicMode && !previewMode) return res.status(404).json({error:"Pilot disabled"});
        if(req.method !== "GET" && req.method !== "POST") {
            res.setHeader("Allow","GET, POST");
            return res.status(405).json({error:"Use GET or POST"});
        }
        // Preview Authentication applies only to preview; headers are not authentication.
        // Public mode is untrusted and relies on restricted quotas and sandbox isolation.
        const host = previewMode ? process.env.VERCEL_URL : PUBLIC_HOST;
        const headers = req.headers ?? {};
        const origin = "https://" + host;
        if(typeof host !== "string" || (previewMode && (!PREVIEW_HOST.test(host) || host === PUBLIC_HOST)) ||
           headers.host !== host || headers["sec-fetch-site"] !== "same-origin" ||
           (req.method === "POST" ? headers.origin !== origin || headers["content-type"] !== "application/json" :
                headers.origin !== undefined && headers.origin !== origin)) {
            return res.status(403).json({error:"Preview origin required"});
        }
        let domain;
        if(req.method === "POST") {
            if(headers["transfer-encoding"] || !/^[0-9]{1,3}$/.test(headers["content-length"] ?? "") || Number(headers["content-length"]) > 128) {
                return res.status(413).json({error:"Invalid request size"});
            }
            domain = req.body?.domain;
            if(!req.body || typeof req.body !== "object" || Array.isArray(req.body) ||
               Object.keys(req.body).length !== 1 || !Object.hasOwn(req.body,"domain") || !canonicalDomain(domain)) {
                return res.status(400).json({error:"Enter a valid public hostname"});
            }
        } else if(headers["transfer-encoding"] || (headers["content-length"] !== undefined && headers["content-length"] !== "0")) {
            return res.status(413).json({error:"Invalid request size"});
        }
        const allowed = process.env.DOMAIN_GUARD_PILOT_ALLOWLIST;
        if(previewMode && (!canonicalDomain(allowed) || JSON.stringify({domain:allowed}).length > 128)) {
            return res.status(503).json({error:"Pilot authorization unavailable"});
        }
        if(req.method === "POST" && previewMode && domain !== allowed) return res.status(403).json({error:"Pilot domain not authorized"});
        // Never use the integration's unrestricted shared Redis credential.
        const quotaUrl = process.env.UPSTASH_REDIS_REST_URL;
        const quotaToken = process.env.DOMAIN_GUARD_QUOTA_TOKEN;
        if(process.env.DOMAIN_GUARD_QUOTA_ACL_VERIFIED !== "1" || quotaToken === process.env.UPSTASH_REDIS_REST_TOKEN || !quotaEndpoint(quotaUrl,quotaToken)) {
            return res.status(503).json({error:"Restricted quota credential required"});
        }
        const budget = previewMode ? previewBudget(process.env) : null;
        if(previewMode && !budget) return res.status(503).json({error:"Staging budget unavailable"});
        const now = Date.now();
        const identity = publicMode ? publicQuotaIdentity(headers, process.env, utcWindows(now)[2]) : undefined;
        if(publicMode && !identity) return res.status(503).json({error:"Public admission unavailable"});
        if(req.method === "GET") {
            res.setHeader("X-DomainGuard-Hosted","enabled");
            if(previewMode) res.setHeader("X-DomainGuard-Pilot",allowed);
            return res.status(204).end();
        }
        let phase = "worker-files";
        try {
            const workerFiles = await files();
            phase = "quota-setup";
            const reserve = quota({url:quotaUrl,token:quotaToken,identity,clock:()=>now});
            phase = "admission";
            const result = await runPilot(domain,{
                authorize:async candidate=>publicMode || (previewMode && candidate === allowed),
                reserve:async()=>{
                    phase = "quota-reservation";
                    return reserve();
                },
                lookupApproved:async candidate=>{
                    phase = "dns-resolution";
                    return lookup(candidate);
                },
                workerFiles,
                createSandbox:async options=>{
                    phase = "sandbox-create";
                    const instance = previewMode
                        ? await createPreviewSandbox(options, budget, sandbox, stagingFetch)
                        : await sandbox(options);
                    return {
                        writeFiles:async(...args)=>{
                            phase = "sandbox-write";
                            return instance.writeFiles(...args);
                        },
                        runCommand:async(...args)=>{
                            phase = "worker-command";
                            return instance.runCommand(...args);
                        },
                        stop:async(...args)=>{
                            phase = "sandbox-cleanup";
                            return instance.stop(...args);
                        }
                    };
                }
            });
            return res.status(200).json(result);
        } catch(error) {
            const status=error instanceof GatewayError?error.status:503;
            // Log only fixed stage labels and application-owned HTTP statuses.
            console.error("DOMAIN_GUARD_PILOT_FAILURE", JSON.stringify({status,phase}));
            return res.status(status).json({error:"Pilot scan unavailable or declined"});
        }
    };
}

export default createHandler();
