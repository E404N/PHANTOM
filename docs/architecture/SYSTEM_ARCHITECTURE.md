# PHANTOM System Architecture

- **Organization:** E404N
- **Repository:** `https://github.com/E404N/PHANTOM`
- **Container Image:** `ghcr.io/e404n/phantom`

## High-Level Diagram

```mermaid
flowchart LR
  UI["React 19 Console<br/>(In-Memory Bearer Auth)"] -->|HTTPS /api/v1| API["Express API Gateway<br/>(Rate Limit · Zod · Audit)"]
  API --> AUTH["Auth & RBAC<br/>(scrypt · HMAC-SHA256)"]
  API --> S["Sentinel<br/>(SSRF-Guarded DNS/TLS)"]
  API --> N["NeuralCore<br/>(Lexical Centroid ML)"]
  API --> L["LogHunter<br/>(JSONL/Syslog/CLF/KV)"]
  API --> G["GraphX<br/>(Centrality / BFS)"]
  API --> I["Intel<br/>(IOC / STIX 2.1)"]
  API --> F["Forensic<br/>(SHA-256/512 · Entropy)"]
  API --> M["Monitor<br/>(Live / Ready / Metrics)"]
  API --> R["Reporting<br/>(JSON/CSV/HTML + SHA-256)"]
  S & N & L & G & I & F & R --> DB["Persistent Store<br/>(Atomic JSON / PG Ready)"]
```

## Trust Boundaries

1. **Browser Client -> API Gateway:** Unauthenticated requests are restricted to `/health`, `/health/live`, `/health/ready`, `/openapi.json`, `/auth/status`, `/auth/setup` (first-run only), and `/auth/login`. All other endpoints verify HMAC-SHA256 Bearer tokens and RBAC roles (`admin`, `analyst`, `viewer`).
2. **API Gateway -> External Network (Sentinel):** Strictly gated by `validatePublicHostForSSRF` and `isBlockedHostname` blocking loopback, private RFC1918, link-local cloud metadata (`169.254.169.254`), IPv4-mapped IPv6, and obfuscated decimal/hex/octal IPv4 literals.
3. **API Gateway -> Uploaded Evidence (Forensic):** Enforces decoded size limit (2 MB default), computes cryptographic hashes (`SHA-256`, `SHA-512`, `SHA-1`, `MD5`) and entropy purely in memory, and never executes uploaded artifacts.
4. **API Gateway -> Report Downloads (Reporting):** Escapes untrusted strings in HTML, neutralizes spreadsheet formulas in CSV, and emits `X-Report-SHA256` digest headers.
