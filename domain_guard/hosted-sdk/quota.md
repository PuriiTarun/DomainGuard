# Hosted quota and restricted Redis access

The hosted gateway uses a server-side atomic Upstash Redis quota. Credentials must never be sent to the browser or committed to Git. Use a dedicated restricted ACL user whose key pattern permits only `domainguard:scan-quota:v1` and whose allowed commands are `EVAL`, `GET`, `SET` and `TIME`. The underlying Redis database may be shared with other applications; **never** broaden this user's ACL or modify another application's keys or credentials.

Initialize the quota key once using the provider's trusted administration console before activation:

```text
SET domainguard:scan-quota:v1 v1:0:0:0:0:0 NX
```

Never reset or fork existing quota state. One script uses Redis time and one conditional write on the existing key. Aggregate ceilings are 10 per UTC day, 100 per UTC month and a shared 35-second cooldown. Public scans are limited to 8 daily and 80 monthly. A public network may receive 2 daily and 10 monthly. Protected preview can use reserved and otherwise unused aggregate capacity, subject to the same cooldown. Reservations count even if DNS, Sandbox creation or the probe fails. Missing, malformed, oversized, unavailable or exhausted state denies admission.

### Migration and rotation

The first admitted reservation migrates valid v1 state to v2 on the same key and preserves current UTC counters and cooldown. If legacy activity exists in the current month, preview may continue within the remaining aggregate allowance and public admission waits until the next UTC month because historical network allocations cannot be reconstructed. The old v1 script rejects v2 state. Keep public activation off, account for all old aliases and writers before rollout, and never restore v1 state as a rollback shortcut. A legacy rollback with v2 state stays fail closed.

Use a dedicated 32-byte, hex-encoded HMAC key. The persisted monthly key fingerprint prevents a replacement key from minting fresh public buckets in the same month. If the key changes after public activity, public requests are declined through month rollover while preview still uses the existing aggregate state. Coordinate rotation and retire stale writers before rollover. Month rotation uses Redis time and preserves a cooldown crossing midnight. Missing state needs operator review. Initialization is only for a genuinely unused isolated key.

### Identity and retention

Public admission is disabled by default. A separate ingress-verification gate requires approved staging evidence that direct Vercel ingress supplies one trustworthy `x-vercel-forwarded-for` address. Do not use alternate headers or trust a proxy without an independently verified contract. IPv4-mapped IPv6 shares its IPv4 bucket, and native IPv6 is grouped by /64. Shared NATs and VPN exit networks share limits, and distributed networks remain constrained by the aggregate limits.

The state stores only truncated keyed monthly pseudonyms, counts, and timestamps. It contains no raw IP, hostname, or HMAC key. The 80 public monthly admissions bound distinct buckets to 80, with an 8 KiB cap on state. An admitted reservation in a new UTC month removes prior buckets. During inactivity they may persist until a reservation or authorized retirement cleanup. No new Redis key, command, or reservation round trip is required.

The gateway requires `DOMAIN_GUARD_QUOTA_TOKEN` and `DOMAIN_GUARD_QUOTA_ACL_VERIFIED=1` in its trusted Vercel environment. It must not use the application's unrestricted Upstash token. The restricted token's ACL and atomic reservation behavior need independent testing with `scripts/verify-quota-acl.mjs` and `scripts/verify-quota-live.mjs`; the live check consumes a reservation and requires an explicit test flag.

These limits reduce abuse and resource usage, but do **not** guarantee zero cost or prevent quota exhaustion by another visitor. Monitor Vercel Sandbox usage, quotas and provider billing. Provider outages and exhausted quotas disable hosted website checks rather than permit unmetered scans; the browser-side DNS/email report remains available. See [hosted release and rollback guidance](../../docs/hosted.md).
