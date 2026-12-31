# Optional checker statistics

Collection is off by default. No provisioning, deployment or consent decision is implied by this code. The local scanner, CLI, policy pages, pilot and previews do not participate. Terms already refer to the Privacy Notice.

## What to count

The public checker runs DNS in the browser. One submission can make ten resolver requests and a separate website availability request. Access logs cannot tell whether DNS finished. Do not use access logs, scanner IDs, quota counters or network pseudonyms to count people.

An unchecked box on the canonical production checker opts in for that document only. Nothing is read from analytics storage or sent before selection. Reopening or refreshing requires a new choice. Unchecking aborts pending sends and invalidates that choice's check callbacks even after re-selection. It clears the shared date when storage permits. In-flight events can still arrive. Clear site data to remove a stale date. Consent is independent per tab.

| Column | Counted unit |
| --- | --- |
| views | Checker documents where someone opted in, once per document. Excludes other pages and visitors who declined. |
| daily_browsers | Approximate distinct participating browser storage profiles per UTC day. On opt-in, compare the browser's UTC date to the shared date string in local storage. Send only the event name on a new date. |
| dns_started | Valid submissions accepted after the active check and cooldown guards while opted in. Excludes demo reports. |
| dns_complete | DNS returned a complete report before any website work. Findings can still be negative. |
| dns_incomplete | A partial report, including resolver failures or timeouts returned as incomplete. |
| dns_failed | A non-cancellation exception before DNS returned a report. Count this plus incomplete only under a label such as “did not yield a complete DNS report”. |
| web_started | An enabled capability led to a browser POST attempt. This is neither admission nor proof of worker execution. |
| web_complete | A complete website response passed merge validation. |
| web_unavailable | Availability failed or was disabled, or a requested probe failed, was invalid or incomplete. Includes cases without a POST. |

A visit is a session that could include several page views. We do not sessionize, measure unique tool users or deduplicate people. The date is identical for all browsers on a given day, never transmitted and has no automatic storage expiry. It is replaced on a later day's opt-in. Storage blocking suppresses the estimate. Web Locks serialize cooperating tabs where supported. Without locks, simultaneous reads can double count. An opt-out clears the shared date without changing other tabs' consent. Same-document re-selection restores the marker without a second same-day estimate. Another document after withdrawal, storage clearing, private browsing or multiple devices can inflate counts. An open page crossing midnight generates no new estimate until a new opt-in. A marker written before delivery can suppress a later estimate after network failure. Shared devices can lower it. Client clocks and server receipt days may differ.

The client emits each event at most once per attempt, never retries and never waits for collection. Cancellation, consent changes, page exits, blocking, outages and UTC boundaries can separate starts from outcomes. Never infer failures by subtraction. Simple crawlers rarely check boxes. Same-origin checks deter browser cross-site submissions, but scripted clients can forge headers and replay events. There is no reliable bot exclusion or server deduplication without more data. Keep anomalous, test and outage periods out of claims and document exclusions.

## Architecture and cost

[Vercel Web Analytics](https://vercel.com/docs/analytics/privacy-policy) uses a request hash with a 24-hour session lifetime. Possible fields include referrer, filtered query parameters, city and browser details. Even with URL filtering this exceeds our purposes. [Pricing](https://vercel.com/docs/analytics/limits-and-pricing) lists 50,000 monthly Hobby events and no Hobby custom events. Custom events would still involve provider processing and require an eligible plan. Leave Web Analytics, public sharing and drains off.

Instead the browser sends an empty same-origin POST to a fixed path with one allowlisted header. No cookies, referrer, client IDs, URL parameters, domains or findings are included by the client. The collector validates production, host, origin and event, then sends fixed [transaction commands](https://upstash.com/docs/redis/features/restapi) over TLS to a dedicated store. The store holds daily event totals and short-lived aggregate admission counters. No public reads or per-event application logs. A missing or failed expiry acknowledgement is an error. Check actual TTLs separately because transaction execution errors may leave partial effects.

A valid event reaching the function can trigger two Redis transactions with six commands total, plus transaction overhead. An opted-in first view with one complete DNS check and a disabled website gate normally emits five events. Reads use one HMGET per day. [Upstash pricing](https://upstash.com/docs/redis/overall/billing) lists 500,000 monthly commands on Free and $0.20 per 100,000 commands on pay-as-you-go. Check ACL availability, billing units, bandwidth, region, [Vercel limits](https://vercel.com/pricing) and permitted use first. No spending is authorized. Public endpoint abuse can consume capacity even with collection off. Require approved edge limits specific to this path and cost alerts before rollout. Never share scan capacity.

## Abuse controls and cost limits

These conservative starting limits are proposals for review. Every syntactically valid event competes for the same 30 slots per UTC minute and 1,000 per UTC day, across all clients and event types. Each warm function also stops after 30 attempts in the minute and caches daily exhaustion. Cold starts lose local state. The shared transaction increments both admission counts and sets absolute expiries one minute after each window ends. Fixed windows permit bursts across boundaries. Require a single authoritative transactional store, no early eviction and synchronized clocks.

Malformed requests return 400 before storage. Disabled collection returns 404. Rejected reservations return 429. Store errors return 503 without retries. Only a confirmed reservation can trigger the separate event transaction. Uncertain writes, failed transactions or distributed bursts can consume slots without recording events. Expiry failures require investigation. Discard saturated periods from reporting.

At most 1,000 event transactions per day means 2,000 event commands. At full use with no rejections the two transactions together use 6,000 commands/day or 186,000 over 31 days before overhead and reporting. **There is no application-level dollar guarantee.** Every remote admission attempt costs another four commands even if rejected, and requests incur platform usage before application checks. Distributed callers can exhaust participation or inflate valid event names. Neither Fetch Metadata nor the checkbox authenticates a browser. No static client token, IP-derived identity or scanner resource is used.

Before setting the edge flag, require a separately approved, path-specific edge policy. Block the route when off. When on, reject alternate hosts, non-POST methods, nonempty bodies and cross-origin requests before invocation. Validate provider bot filtering and a proposed 12 requests per source per minute with a 429 action on this path only. Review any provider network metadata processing first. [Vercel limits are regional](https://vercel.com/docs/vercel-firewall/vercel-waf/rate-limiting). Verify available plan features and independent no-overage ceilings for ingress, compute and database use. [Spend alerts and pausing can lag](https://vercel.com/changelog/improved-hard-caps-for-spend-management). Never pause the scanner or unrelated projects as an analytics control. If a zero-spend boundary or adequate forgery controls cannot be established, keep the feature off.

## Isolated verification plan (requires separate authorization)

### Redis

Use a disposable database containing only synthetic data, separate from every scanner and production store. Record effective grants, region and plan without credential values. Use distinct restricted REST identities and an independent operator to inspect TTLs. Never give the application administrative privileges.

| Probe | Required result |
| --- | --- |
| Writer runs the exact four-command limiter and two-command event transactions via /multi-exec | Positive integers, expiry acknowledgements of 1, monotonically increasing counts under concurrency |
| Writer tries HMGET, HGETALL, GET, SET, DEL, EVAL and SCAN on disposable fixtures where applicable | Explicit permission denial, no side effects |
| Reader queries daily fields via /pipeline HMGET | Expected totals, nulls for missing fields, no access to limiter keys |
| Reader tries HINCRBY, EXPIREAT, SET, DEL, EVAL and SCAN | Permission denial and unchanged data and TTL |
| Both roles try their normally permitted commands on a synthetic off-prefix key, directly and in a mixed transaction or pipeline | Off-prefix commands denied, inspect each result and verify no forbidden change. Check permitted partial effects separately. |
| Missing or revoked credential | Denied without returning data |

Use harmless test values only. Inspect every REST subreply even on HTTP 200. Verify minute and day expiry timestamps and the fixed day-start plus 90 days for reports. Repeated increments must not slide expiry. Exercise short-lived synthetic twins past expiry and verify disappearance. Test a deliberately denied expiry on disposable data and check for orphaned keys. Confirm 30/31 and 1,000/1,001 across independent callers using counters seeded immediately below limits. Stop on unexpected access, missing TTL or billing uncertainty. Revoke test roles and retire fixtures with the operator's approval.

### Vercel framing

Run `node tests/browser/usage.mjs` with `DOMAIN_GUARD_TEST_BROWSER` pointing to Chrome for loopback evidence. [Fetch](https://fetch.spec.whatwg.org/) specifies a zero length for a bodyless POST. An empty referrer with same-origin policy avoids sending the page URL. [Vercel request headers](https://vercel.com/docs/headers/request-headers) do not establish end-to-end preservation of every required field.

1. Obtain explicit authorization for a separate access-controlled staging origin and a synthetic framing-only handler with no store or scanner. Keep normal preview gates closed. Use an exact staging host in that isolated fixture, never add it to production admission. If protection intercepts credential-free requests, stop and document the mismatch.
2. Use the shipped client with synthetic opt-in in Chrome, Firefox and Safari. Compare browser and function assertions over supported HTTP versions. Return only pass/fail for each field. Do not log raw headers, addresses, bodies, URLs or credentials.
3. Require POST to exactly `/api/usage`, canonical Host, Origin equal to the full HTTPS origin, Sec-Fetch-Site and Sec-Fetch-Mode both `same-origin`, Sec-Fetch-Dest `empty`, Content-Length `0`, zero bytes and one allowed X-Usage. Require absent Transfer-Encoding, Content-Type, Referer, Cookie and Authorization. Confirm 204 with no response data and no caching. Treat stripped or rewritten required fields as blockers.
4. With bounded synthetic fixtures verify rejection of missing fields, null or foreign Origin, wrong method, unknown event, query strings and nonempty payloads. Confirm no storage calls. Verify the route-specific edge rule and 429 response without a load test. Verify withdrawal, independent tabs, blocked storage and DNS-only fallback with synthetic responses. Remove the fixture after review.

## Privacy review before activation

Treat network metadata and the device date as potentially personal. Do not describe processing as anonymous. The Vercel project reported a US default function region (iad1). Requests can cross other edge locations. Vercel sees IP, time, request headers and browser metadata even though application counters exclude them. Upstash receives the service connection, authorization and commands, without visitor headers. Database location is undecided. Day keys expire at midnight UTC 90 days after the counted day starts. Provider security logs, backups and exports have separate lifetimes. Dashboard visibility is not a deletion guarantee. Verify processing countries, subprocessor lists, log access, retention, deletion and transfer terms with both providers before activation. Update the notice with verified details. Keep only needed aggregated reporting figures and delete private extracts after review.

- [Alberta PIPA](https://www.alberta.ca/personal-information-protection-act-overview) is the first provincial question for this Alberta project. Confirm whether the operator is covered and whether a personal-purpose exclusion survives public operation and career reporting. Apply reasonable purposes, minimal collection, safeguards and advance notice regardless. For [foreign processing](https://www.alberta.ca/collecting-personal-information), provide access to the relevant practices and an accountable contact.
- [PIPEDA](https://www.priv.gc.ca/en/privacy-topics/privacy-laws-in-canada/the-personal-information-protection-and-electronic-documents-act-pipeda/pipeda-compliance-help/bus_pipeda_intro/bus_101_01/) depends on commercial activity and jurisdiction. Alberta's substantially similar law can govern intraprovincial activity. Reassess cross-border commercial processing, monetization, sponsorship or business use. Free access alone does not decide applicability.
- [GDPR](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng) Article 3 requires checking establishment, offering services to people in the EEA or monitoring their behaviour. Mere accessibility does not resolve targeting. Review lawful bases for metadata and measurement separately, consent evidence and withdrawal, processor contracts, rights and international transfer safeguards. [ePrivacy Article 5(3)](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:62017CJ0673) and national rules can cover the date even without personal data. It is optional storage. Do not presume exemption.
- Review UK GDPR and [PECR](https://ico.org.uk/for-organisations/direct-marketing-and-privacy-and-electronic-communications/guidance-on-the-use-of-storage-and-access-technologies/what-are-the-exceptions/) for UK reach. External résumé use makes an improvement-only statistics exception uncertain. No evidence currently establishes [California CCPA](https://oag.ca.gov/privacy/ccpa) business thresholds. Revisit as audience or business use changes.

Before activation, obtain written answers on edge and database processing countries, replica and support access, security and bot log retention, backups after key expiry, deletion timelines and transfer mechanisms. Determine whether résumé publication needs separate consent, what evidence of withdrawal is required, and how to support access or deletion without adding identifiers.

Have qualified counsel confirm scope, consent wording and proof (no per-person consent record exists), minors, foreign processing and rights handling. Keep off while unresolved. The maintainer should offer a private contact, verify requests proportionately, address accessible provider records and explain why individual events cannot be located in counters. Never solicit scan details to reconstruct identity. Review incident and breach notification duties with providers.

## Approval gates and rollback

1. Obtain approval for legal terms, costs, separate infrastructure, secrets and any deployment. Keep production website scanning disabled and preview authentication intact.
2. Use a dedicated database and [restricted ACL tokens](https://upstash.com/docs/redis/features/security) as described in the isolated verification plan. Writer needs HINCRBY and EXPIREAT with transaction support on `dg:usage:v1:*` and `dg:limits:v1:*`. Reader needs only HMGET on `dg:usage:v1:*`. Verify allowed commands, denied reads/writes and off-prefix denial in isolation. Never use a default token or quota database. If these restrictions cannot be enforced, stop.
3. Only after approval set Production-only `USAGE_URL` (HTTPS Upstash origin without trailing slash), secret `USAGE_WRITE_TOKEN`, `USAGE_ACL_VERIFIED=1`, `USAGE_EDGE_VERIFIED=1` and `DOMAIN_GUARD_USAGE=1` for both build and runtime. Keep reader credentials off Vercel. These attestations require actual ACL, ingress, bot and budget validation. Neither flag verifies the external controls.
4. Verify both builds locally with fake settings. Before promotion use separately authorized isolated validation with synthetic data. Check the exact origin, empty POST framing, consent and withdrawal, no data in logs, disabled previews, denied requests, expiry and DNS fallback under store failure. Verify runtime versions, protection and quotas again. Require explicit production approval.
5. Monitor 4xx/5xx, anomalous rates, TTLs and billing. To stop collection revoke the dedicated writer, block the route, remove flags and roll back to a disabled build with approval. Retire enabled deployment URLs. Changing variables alone does not update existing builds. Resolve orphaned keys with the database owner. Keep scanner settings untouched.

## Private dashboard

With Node 24 and only the dedicated `USAGE_URL` and `USAGE_READ_TOKEN` in a trusted local shell, run an inclusive UTC range of up to 90 days, for example:

```sh
node scripts/usage-report.mjs 2027-01-01 2027-01-31
```

Even legitimate traffic can make these totals incomplete. The limits of 30 events per UTC minute and 1,000 per UTC day are shared across all visitors. Six first-time opt-ins with one DNS check each can use all 30 slots in a minute at five events each. A check can still finish normally after the collector accepts its start but drops its completion. The dashboard cannot flag these gaps from totals alone. Check for HTTP 429 responses on `/api/usage` before reporting. Exclude affected days from comparisons and never treat missing completions as failed checks.

Compare daily rows and observed totals over full days within retention. A missing row may mean no participation, expiry or downtime. Confirm coverage independently before quoting a period. Never add daily estimates to claim monthly unique people. Save the dates, version, definition and exclusions privately. No historical backfill.

Example wording once supported by measured data:

- “From [start] through [end] UTC, opt-in browsers recorded [N] complete DNS checks and [M] incomplete reports.”
- “Recorded [V] opted-in checker page views over [D] days, with a peak of approximately [B] participating browser profiles on [date] UTC.”
