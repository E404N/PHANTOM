# PHANTOM Roadmap

## Completed (Current Build)
- Full-stack TypeScript/React/Express architecture serving `/api/v1/*` and OpenAPI 3.1.
- First-run admin claim flow, salted `scrypt` password hashing, HMAC-SHA256 Bearer auth, RBAC.
- Hardened SSRF guard blocking loopback, RFC1918, metadata, IPv4-mapped IPv6, and obfuscated IPv4 forms.
- All 8 core modules: Sentinel, NeuralCore, LogHunter, GraphX, Intel (with STIX 2.1 export), Forensic (with SHA-256 & SHA-512), Monitor (including `/health/live`, `/health/ready`, `/metrics`), and Reporting (with `X-Report-SHA256`).
- Automated unit and security regression test suite (`npm test`).
- Multi-stage non-root `Dockerfile`, `compose.yaml`, and GitHub Actions workflows (`ci.yml`, `security.yml`, `codeql.yml`, `docker.yml`, `release.yml`).

## Planned / Requires External Infrastructure
- Push repository to `https://github.com/E404N/PHANTOM` and tag `v1.0.0` to trigger official GitHub Release and `ghcr.io/e404n/phantom` publication.
- PostgreSQL persistence driver with versioned SQL migrations for multi-instance production deployments.
- Optional external threat-feed connectors (VirusTotal, AbuseIPDB, URLhaus, OTX) via server-side API keys.
- Persistent Redis/BullMQ worker queue for high-volume streaming log ingestion.
