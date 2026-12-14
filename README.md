<p align="center">
  <img src="assets/banners/phantom-banner.svg" width="100%" alt="PHANTOM Project Banner"/>
</p>

<p align="center">
  <strong>Find the Signal. Understand the Threat. Build the Defense.</strong><br/>
  <em>"When others see an error, we investigate it."</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-22C55E?style=flat-square" alt="License: MIT"/>
  <img src="https://img.shields.io/badge/version-v1.0.0--rc.1-06B6D4?style=flat-square" alt="Version: v1.0.0-rc.1"/>
  <img src="https://img.shields.io/badge/Node.js-22%2B-339933?style=flat-square" alt="Node.js 22+"/>
  <img src="https://img.shields.io/badge/React-19-61DAFB?style=flat-square" alt="React 19"/>
  <a href="https://github.com/E404N/PHANTOM"><img src="https://img.shields.io/badge/repo-E404N%2FPHANTOM-11151B?style=flat-square" alt="E404N/PHANTOM"/></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/security-policy-22C55E?style=flat-square" alt="Security Policy"/></a>
</p>

---

## Overview

**PHANTOM** is a modular, defensive open-source security intelligence and data analysis platform built by **E404N**. It unifies indicator inspection, explainable anomaly detection, structured log analytics, graph relationship correlation, threat intelligence management, safe forensic file inspection, platform observability, and report generation in a single console.

All security analysis capabilities operate strictly within authorized environments using SSRF guards (including obfuscated IP normalization), target validation, safe in-memory file handling, and transparent evidence-versus-inference separation.

---

## Architecture

<p align="center">
  <img src="assets/diagrams/phantom-architecture.svg" width="100%" alt="PHANTOM Architecture Diagram"/>
</p>

See [docs/architecture/SYSTEM_ARCHITECTURE.md](docs/architecture/SYSTEM_ARCHITECTURE.md) for Mermaid diagrams and trust boundaries.

## Investigation Pipeline

<p align="center">
  <img src="assets/diagrams/phantom-workflow.svg" width="100%" alt="PHANTOM Workflow Diagram"/>
</p>

---

## Core Modules

<p align="center">
  <img src="assets/diagrams/phantom-modules.svg" width="100%" alt="PHANTOM Modules Overview"/>
</p>

| Module | Capability | Status |
| :--- | :--- | :--- |
| **01. Sentinel** | URL, domain, IP validation, SSRF-guarded DNS & TLS inspection, observed-evidence risk scoring | Implemented |
| **02. NeuralCore** | Feature extraction, deterministic anomaly scoring, model evaluation metrics & version history | Implemented |
| **03. LogHunter** | JSONL, Syslog, CLF/Nginx & KV parsing, pattern detection, time-window aggregation & export | Implemented |
| **04. GraphX** | Indicator correlation graph with degree/betweenness/closeness centrality & connected components | Implemented |
| **05. Intel** | IOC lifecycle, normalization, deduplication, tagging, CSV/JSON & STIX 2.1 bundle export | Implemented |
| **06. Forensic** | Safe metadata extraction, SHA-256/SHA-512/SHA-1/MD5 hashing, entropy, magic-bytes & custody log | Implemented |
| **07. Monitor** | Live runtime health, `/health/live`, `/health/ready`, Prometheus `/metrics`, latency & audit trail | Implemented |
| **08. Reporting** | JSON, CSV, and printable HTML/PDF reports with `X-Report-SHA256` integrity digest | Implemented |

---

## Quick Start

### Prerequisites
- Node.js 22+ or Docker Compose

### Local Development
```bash
git clone https://github.com/E404N/PHANTOM.git
cd PHANTOM
npm install
cp .env.example .env
npm run dev
```

Open `http://localhost:3000`. On first launch, claim the local administrator password via the inline setup form or configure `PHANTOM_ADMIN_PASSWORD` in `.env`.

### Docker Deployment
```bash
docker compose up -d --build
# Optional PostgreSQL profile:
# docker compose --profile postgres up -d
```

Once released to GitHub Container Registry via `.github/workflows/release.yml`, the official image reference is:
```bash
docker pull ghcr.io/e404n/phantom:1.0.0
```

### Verification
```bash
npm run lint
npm test
npm run build
```

---

## Security Policy

PHANTOM enforces:
- Strict SSRF protections (scheme allowlist, obfuscated decimal/hex/octal IPv4 normalization, IPv4-mapped IPv6 detection, DNS validation, private/loopback/link-local/metadata IP blocking).
- Server-side `scrypt` password hashing with per-user salts and timing-safe checks.
- In-memory `Authorization: Bearer` HMAC-SHA256 session tokens with RBAC enforcement.
- Strict file size and type validation with zero execution of uploaded artifacts.
- Path traversal confinement, HTML escaping, and CSV formula neutralization.
- Structured audit logging and graceful shutdown handling.

See [SECURITY.md](SECURITY.md) for disclosure procedures and [docs/deployment/OBSERVABILITY.md](docs/deployment/OBSERVABILITY.md) / [docs/deployment/DISASTER_RECOVERY.md](docs/deployment/DISASTER_RECOVERY.md) for operations.

---

## Roadmap

<p align="center">
  <img src="assets/diagrams/phantom-release.svg" width="100%" alt="PHANTOM Release Roadmap"/>
</p>

See [ROADMAP.md](ROADMAP.md), [CHANGELOG.md](CHANGELOG.md), and [CONTRIBUTING.md](CONTRIBUTING.md).

---

## License

Released under the [MIT License](LICENSE). Built by **E404N** (`https://github.com/E404N/PHANTOM`).
