# Contributing

Use a new branch from main and open a pull request. Keep changes focused and
document behavior changes in the appropriate guide. Run tests using Python 3.12+
and Node.js 24:

```sh
python -m pip install -e '.[dev]'
npm ci --ignore-scripts
python scripts/check_security.py --offline-only
```

Run the full security verification with Gitleaks installed, and audit dependencies
before release. Keep the three hosted package manifests and lockfiles in sync when
updating the hosted SDK; verify packaging parity.

Do not commit credentials, .env files, private scan reports or provider metadata.
Use controlled local fixtures and mocked providers for tests; do not scan unrelated
systems, use production credentials in CI, or weaken the strict CSP, destination
screening, request limits or quota permissions. Report vulnerabilities privately
as described in SECURITY.md. Hosted changes require staged verification following
docs/hosted.md before production promotion.
