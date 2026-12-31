# Optional checker statistics

Collection is off by default. No provisioning, deployment or consent decision is implied by this code. The local scanner, CLI, policy pages, pilot and previews do not participate. Terms already refer to the Privacy Notice.

## What to count

The public checker runs DNS in the browser. One submission can make ten resolver requests and a separate website availability request. Access logs cannot tell whether DNS finished. Do not use access logs, scanner IDs, quota counters or network pseudonyms to count people.

An unchecked box on the canonical production checker opts in for that document only. Nothing is read from analytics storage or sent before selection. Reopening or refreshing requires a new choice. Unchecking stops new events and clears the date when storage permits. In-flight events can still arrive. Clear site data to remove a stale date. Consent is independent per tab.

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

A visit is a session that could include several page views. We do not sessionize, measure unique tool users or deduplicate people. The date is identical for all browsers on a given day, never transmitted and has no automatic storage expiry. It is replaced on a later day's opt-in. Storage blocking suppresses the estimate. Concurrent tabs, clearing storage, withdrawal, private browsing and different devices can inflate it. Shared devices can lower it. Client clocks and server receipt days may differ.

The client emits each event at most once per attempt, never retries and never waits for collection. Cancellation, consent changes, page exits, blocking, outages and UTC boundaries can separate starts from outcomes. Never infer failures by subtraction. Simple crawlers rarely check boxes. Same-origin checks deter browser cross-site submissions, but scripted clients can forge headers and replay events. There is no reliable bot exclusion or server deduplication without more data. Keep anomalous, test and outage periods out of claims and document exclusions.

## Architecture and cost

[Vercel Web Analytics](https://vercel.com/docs/analytics/privacy-policy) uses a request hash with a 24-hour session lifetime. Possible fields include referrer, filtered query parameters, city and browser details. Even with URL filtering this exceeds our purposes. [Pricing](https://vercel.com/docs/analytics/limits-and-pricing) lists 50,000 monthly Hobby events and no Hobby custom events. Custom events would still involve provider processing and require an eligible plan. Leave Web Analytics, public sharing and drains off.

Instead the browser sends an empty same-origin POST to a fixed path with one allowlisted header. No cookies, referrer, client IDs, URL parameters, domains or findings are included by the client. The collector validates production, host, origin and event, then sends fixed [transaction commands](https://upstash.com/docs/redis/features/restapi) over TLS to a dedicated store. Only the UTC day, event name and count are persisted by this application. No public reads or per-event application logs. A missing or failed expiry acknowledgement is an error. Check actual TTLs separately because transaction execution errors may leave partial effects.

Each event adds one Vercel request and function invocation and two Redis operations plus transaction overhead. An opted-in first view with one complete DNS check and a disabled website gate normally emits five events. Reads use one HMGET per day. [Upstash pricing](https://upstash.com/docs/redis/overall/billing) lists 500,000 monthly commands on Free and $0.20 per 100,000 commands on pay-as-you-go. Check ACL availability, billing units, bandwidth, region, [Vercel limits](https://vercel.com/pricing) and permitted use first. No spending is authorized. Public endpoint abuse can consume capacity even with collection off. Require approved edge limits specific to this path and cost alerts before rollout. Never share scan capacity.

## Privacy review before activation

Treat network metadata and the device date as potentially personal. Do not describe processing as anonymous. The Vercel project reported a US default function region (iad1). Requests can cross other edge locations. Vercel sees IP, time, request headers and browser metadata even though application counters exclude them. Upstash receives the service connection, authorization and commands, without visitor headers. Database location is undecided. Day keys expire at midnight UTC 90 days after the counted day starts. Provider security logs, backups and exports have separate lifetimes. Dashboard visibility is not a deletion guarantee. Verify processing countries, subprocessor lists, log access, retention, deletion and transfer terms with both providers before activation. Update the notice with verified details. Keep only needed aggregated reporting figures and delete private extracts after review.

- [Alberta PIPA](https://www.alberta.ca/personal-information-protection-act-overview) is the first provincial question for this Alberta project. Confirm whether the operator is covered and whether a personal-purpose exclusion survives public operation and career reporting. Apply reasonable purposes, minimal collection, safeguards and advance notice regardless. For [foreign processing](https://www.alberta.ca/collecting-personal-information), provide access to the relevant practices and an accountable contact.
- [PIPEDA](https://www.priv.gc.ca/en/privacy-topics/privacy-laws-in-canada/the-personal-information-protection-and-electronic-documents-act-pipeda/pipeda-compliance-help/bus_pipeda_intro/bus_101_01/) depends on commercial activity and jurisdiction. Alberta's substantially similar law can govern intraprovincial activity. Reassess cross-border commercial processing, monetization, sponsorship or business use. Free access alone does not decide applicability.
- [GDPR](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng) Article 3 requires checking establishment, offering services to people in the EEA or monitoring their behaviour. Mere accessibility does not resolve targeting. Review lawful bases for metadata and measurement separately, consent evidence and withdrawal, processor contracts, rights and international transfer safeguards. [ePrivacy Article 5(3)](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:62017CJ0673) and national rules can cover the date even without personal data. It is optional storage. Do not presume exemption.
- Review UK GDPR and [PECR](https://ico.org.uk/for-organisations/direct-marketing-and-privacy-and-electronic-communications/guidance-on-the-use-of-storage-and-access-technologies/what-are-the-exceptions/) for UK reach. External résumé use makes an improvement-only statistics exception uncertain. No evidence currently establishes [California CCPA](https://oag.ca.gov/privacy/ccpa) business thresholds. Revisit as audience or business use changes.

Have qualified counsel confirm scope, consent wording and proof (no per-person consent record exists), minors, foreign processing and rights handling. Keep off while unresolved. The maintainer should offer a private contact, verify requests proportionately, address accessible provider records and explain why individual events cannot be located in counters. Never solicit scan details to reconstruct identity. Review incident and breach notification duties with providers.

## Approval gates and rollback

1. Obtain approval for legal terms, costs, separate infrastructure, secrets and any deployment. Keep production website scanning disabled and preview authentication intact.
2. Use a dedicated database and [restricted ACL tokens](https://upstash.com/docs/redis/features/security) scoped to `dg:usage:v1:*`. Writer needs HINCRBY and EXPIREAT with transaction support. Reader needs only HMGET. Verify allowed commands, denied reads/writes and off-prefix denial in isolation. Never use a default token or quota database. If these restrictions cannot be enforced, stop.
3. Only after approval set Production-only `USAGE_URL` (HTTPS Upstash origin without trailing slash), secret `USAGE_WRITE_TOKEN`, `USAGE_ACL_VERIFIED=1` and `DOMAIN_GUARD_USAGE=1` for both build and runtime. Keep reader credentials off Vercel. The flag attests to manual checks, it cannot verify the ACL itself.
4. Verify both builds locally with fake settings. Before promotion use separately authorized isolated validation with synthetic data. Check the exact origin, empty POST framing, consent and withdrawal, no data in logs, disabled previews, denied requests, expiry and DNS fallback under store failure. Verify runtime versions, protection and quotas again. Require explicit production approval.
5. Monitor 4xx/5xx, anomalous rates, TTLs and billing. To stop collection revoke the dedicated writer, block the route, remove flags and roll back to a disabled build with approval. Retire enabled deployment URLs. Changing variables alone does not update existing builds. Resolve orphaned keys with the database owner. Keep scanner settings untouched.

## Private dashboard

With Node 24 and only the dedicated `USAGE_URL` and `USAGE_READ_TOKEN` in a trusted local shell, run an inclusive UTC range of up to 90 days, for example:

```sh
node scripts/usage-report.mjs 2027-01-01 2027-01-31
```

Compare daily rows and observed totals over full days within retention. A missing row may mean no participation, expiry or downtime. Confirm coverage independently before quoting a period. Never add daily estimates to claim monthly unique people. Save the dates, version, definition and exclusions privately. No historical backfill.

Example wording once supported by measured data:

- “From [start] through [end] UTC, opt-in browsers recorded [N] complete DNS checks and [M] incomplete reports.”
- “Recorded [V] opted-in checker page views over [D] days, with a peak of approximately [B] participating browser profiles on [date] UTC.”
