# Hosted scanning modes

Production always supports browser-side DNS and email observations. A separate, disabled-by-default server feature may add one bounded HTTPS HEAD response and TLS/header observations, retaining DNS results if unavailable. The full local scanner provides more coverage.

## What the hosted website probe does

- On submit, the browser accepts a domain or a full HTTP or HTTPS URL and sends only the validated ASCII hostname. IP literals and special-use suffixes are rejected.
- DNS and email lookups go directly to Google Public DNS from the visitor's browser.
- For admitted website checks, the Vercel function re-validates the hostname, resolves both A and AAAA records through the fixed public resolver, refuses all responses containing a non-public or malformed address, and selects one public IPv4.
- The function atomically reserves one scan using a restricted Upstash Redis credential. A single counter limits the entire hosted service to **10 scans per UTC day, 100 per UTC month, and one admission per 35 seconds**, including failed scans. This is a global limit, not a per-user allowance; users may encounter exhausted capacity.
- A short-lived Vercel Sandbox receives only four pinned Python worker modules and a deny-by-default network policy allowing one screened IPv4 /32. The worker verifies TLS for the supplied hostname and sends a single HTTPS HEAD / request. It does not follow redirects, fetch response bodies, or send authentication credentials.
- CPU, runtime, HTTP request/response and report sizes are bounded; the Sandbox is stopped in the success and worker-error paths. The returned report has a strict schema.
- If admission, DNS, provider capacity, or the worker fails, the public DNS-only report remains usable. The website scan is not a certification or security audit.

## Deployment gates

**Production:** Public website scanning stays disabled. Future activation requires separate approval, the existing production flag and exact host, restricted quota credentials, plus independently verified direct Vercel ingress and a dedicated server-only HMAC key. See [quota migration and identity requirements](../domain_guard/hosted-sdk/quota.md). Do not configure those production activation prerequisites during local validation.

**Protected Preview:** Require Vercel Authentication on the exact deployment URL. Scope `DOMAIN_GUARD_PILOT=1` and `DOMAIN_GUARD_PILOT_ALLOWLIST` to the approved Preview branch only. The latter must be one authorized lowercase ASCII hostname with no whitespace, wildcard, list, port or URL. The hostname-free capability GET returns that hostname in `X-DomainGuard-Pilot` to authenticated Preview clients. The form posts only a matching domain. The standalone pilot button uses the returned hostname. The API independently checks exact equality before reserving quota. Production ignores the pilot settings.

The quota credential may access only `domainguard:scan-quota:v1` and Redis `TIME`, `GET`, `SET` and `EVAL`. Verify its ACL and atomic reservations before activation. Every deployment serving live users must share the same database and counter. Preserve all existing integrations.

### Temporary isolated staging exception

Keep the pilot off pending separate approval. Only a protected, disposable test Preview may use an isolated database. Verify its database ID and REST hostname differ from production, override the inherited URL on that branch and use a staging-only restricted secret. Never copy live quota state or promote this Preview.

Pin the independently verified staging origin in `DOMAIN_GUARD_STAGING_REDIS_URL`. It must match the Preview override of `UPSTASH_REDIS_REST_URL`. Matching settings alone cannot prove isolation. Before enabling the pilot:

1. In a fresh isolated database, initialize the string `domainguard:staging:sandbox-remaining:v1` to `4` with NX and the hash `{domainguard:staging:sandbox-remaining:v1}:lease` field `owner` to `idle` with HSETNX. Both must be newly created without expiry. Never reseed either key, restore an earlier snapshot or switch databases during the test.
2. Give a separate ACL user only `EVAL`, `PTTL`, `GET`, `DECR`, `HGET` and `HSET` scoped to those two exact keys. Verify multi-key Lua support, denial of counter resets and isolation from the scan quota in both directions. Store the restricted REST token as `DOMAIN_GUARD_BUDGET_TOKEN` and set `DOMAIN_GUARD_BUDGET_ACL_VERIFIED=1` only after verification. Scope all settings to the protected branch.
3. Use `createPreviewSandbox` in `hosted-backend/preview-sandbox.mjs` for every staging creation, including firewall verification. One atomic operation claims the idle slot and spends one attempt after DNS screening. The SDK can send only one create request per reservation. Only a confirmed stopped session and matching owner permit release. The slot never expires automatically. Losing either key or assigning a TTL blocks admission.

The ACL restricts commands and keys. It cannot require callers to use the Lua ownership checks. A holder of the budget token can issue a direct `HSET` on the lease and overwrite another attempt's owner. Keep that token confined to trusted server code. If misuse is suspected, stop admissions and reconcile provider sessions before trusting the lease again.

Capability GET checks configuration without spending a slot. Scan quota is reserved separately, so even a budget denial can consume scan quota. The live firewall runner remains outside this offline change. Do not run any independent creator or retain older enabled deployments that could bypass the counter.

**Uncertain creation or cleanup.** Pause all staging callers and drain in-flight functions before recovery. Record the deployment, UTC window, remaining count and current attempt ID. In the correct Vercel project, match the `domainguardAttempt` tag to that owner and check Sandbox and session history, including pending and stopping sessions. Never retry creation to check the result. If authorized, stop a matching active session and verify terminal state independently. A timeout or an empty listing alone is insufficient. If the outcome is unclear, leave the slot blocked and obtain provider confirmation.

Only after confirming no pending or live session and no possible late dispatch, obtain operator approval to release the recorded owner using the same atomic compare-and-release operation. A missing or changed owner requires fresh investigation. Never force an idle value or refund a slot. If a release response was lost, inspect current ownership first.

After testing, revoke staging access, confirm all Sandboxes stopped, retire enabled Preview URLs and remove branch overrides. Retain redacted evidence, then delete only the disposable database. Removing flags alone leaves previous deployment snapshots intact.

## Release and rollback

1. Run Python tests, JavaScript tests, packaging parity, Bandit, dependency audits, Gitleaks, and `git diff --check`.
2. Confirm Production has the restricted quota secret and ACL verification flag without modifying the unrestricted job-radar integration. Keep `DOMAIN_GUARD_PUBLIC` absent for the first Production staging deployment.
3. Obtain separate staging authorization before provisioning or making live requests. Keep public production activation off. Verify the exact staging deployment and approved ingress, access and quota controls before any separately authorized release. Environment variable updates do not retroactively change old deployment snapshots.
4. Verify an authorized public-domain scan, an unauthorized/special-use hostname rejection, a quota-exhaustion response, DNS-only fallback, browser report/export and successful Sandbox cleanup; inspect function runtime errors and quotas.
5. Promote only the accepted staged Production deployment. Monitor errors, resource usage and quota. If compromised or abused, remove the activation flag, deploy an updated disabled Production build, and restore/rollback production traffic. Retire older enabled deployment URLs as needed. Do not rely on deleting an environment variable to disable already-built deployments.
6. Keep Preview protected. Do not promote a Preview deployment directly as evidence for the Production build.

## Privacy and permissions

Only assess domains you own, administer or have permission to check. The external destination sees a limited HTTPS HEAD request from the Vercel Sandbox, the hostname via SNI and HTTP Host, and the scan's timing and user agent. Google Public DNS sees browser queries. The quota store holds aggregate and pseudonymous network counters rather than raw IPs or per-domain scan history. Platform infrastructure may retain access metadata. Read the published Privacy notice and Terms.

The existing production DNS-only experience remains available even when the hosted website feature is disabled or the shared quota is exhausted.
