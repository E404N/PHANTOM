# PHANTOM Initial Engineering Audit

- **Organization:** E404N
- **Canonical Repository:** `https://github.com/E404N/PHANTOM`
- **Audit Date:** 2026-12-14
- **Runtime Observed:** Node.js `v22.23.5`, npm `10.9.9`
- **Git Context:** No `.git` metadata present in this sandbox environment.

## 1. Existing Architecture & Working Components

| Component | Path | Status | Notes |
| :--- | :--- | :--- | :--- |
| Express API + Vite server | `server.ts` | Working | Serves `/api/v1/*`, OpenAPI 3.1 spec, `/assets/*`, and React SPA on port 3000 |
| Security helpers | `server/security.ts` | Needs hardening | Solid `scrypt`, HMAC-SHA256 Bearer, SSRF CIDR checks; lacked decimal/hex/octal IP normalization |
| Persistent store | `server/db.ts` | Working (dev) | Atomic temp-file JSON DB (`data/phantom-db.json`); PostgreSQL migration docs/compose needed for production |
| Sentinel module | `server/modules/sentinel.ts` | Working | SSRF-guarded URL/domain/IP inspection, DNS/TLS inspection, observed vs inferred separation |
| NeuralCore module | `server/modules/neuralcore.ts` | Working | Deterministic lexical centroid classifier with real confusion matrix & limitations |
| LogHunter module | `server/modules/loghunter.ts` | Working | Parses JSONL, Syslog, CLF, KV; pattern detection and aggregation |
| GraphX module | `server/modules/graphx.ts` | Working | Degree, closeness, Brandes betweenness centrality, connected components (BFS) |
| Intel module | `server/modules/intel.ts` | Working | IOC normalization, deduplication, tagging, STIX 2.1 bundle export |
| Forensic module | `server/modules/forensic.ts` | Needs SHA-512 | In-memory hashing (SHA-256/SHA-1/MD5), magic bytes, entropy, custody log |
| Reporting module | `server/modules/reporting.ts` | Needs digest | JSON, CSV (formula-neutralized), HTML-printable report; add SHA-256 integrity header |
| Frontend console | `src/App.tsx`, `src/components/*` | Working | 13 pages, dark-first UI, Recharts visualizations, in-memory Bearer auth |

## 2. Gaps Identified & Remediation Plan

1. **Repository & Org Identity:** Update all references from `Error404NotFound/PHANTOM` to canonical `E404N/PHANTOM` (`https://github.com/E404N/PHANTOM`) and container `ghcr.io/e404n/phantom`.
2. **SSRF Normalization:** Add integer/hex/octal IPv4 literal detection to `server/security.ts` so obfuscated loopback/metadata addresses are blocked before DNS or network lookup.
3. **Observability & Operations:** Add `/api/v1/health/live`, `/api/v1/health/ready`, Prometheus-compatible `/api/v1/metrics` (protected), and graceful `SIGTERM`/`SIGINT` shutdown in `server.ts`.
4. **Forensic & Report Integrity:** Add SHA-512 hash calculation in `server/modules/forensic.ts` and `X-Report-SHA256` digest header on report exports.
5. **Automated Test Suite:** No automated tests existed. Add `tests/` covering unit, security regression (SSRF, auth, path traversal, CSV injection), module logic, and API checks runnable via `npm test`.
6. **Containerization & CI/CD:** Add multi-stage non-root `Dockerfile`, `compose.yaml`, `.dockerignore`, and `.github/workflows/{ci,security,docker,release,codeql}.yml` + `dependabot.yml`.
7. **Documentation:** Add `SYSTEM_ARCHITECTURE.md`, `OBSERVABILITY.md`, `DISASTER_RECOVERY.md`, `ROADMAP.md`, `CODE_OF_CONDUCT.md`, and `SUPPORT.md`.

## 3. Release & External Infrastructure Constraints

- This runtime sandbox has no `.git` remote or GitHub/GHCR credentials, so pushing commits, creating the real `v1.0.0` GitHub Release, and publishing `ghcr.io/e404n/phantom` must be executed from an authenticated GitHub environment using the provided CI/CD workflows.
- Persistent storage defaults to atomic JSON (`data/phantom-db.json`) for zero-dependency execution; PostgreSQL production deployment is configured via `compose.yaml`.
