# Changelog

All notable changes to **PHANTOM** will be documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0-preview] - 2026-12-14
### Added
- Full-stack TypeScript runtime serving versioned `/api/v1/*` REST endpoints and OpenAPI 3.1 specification.
- Atomic persistent JSON datastore with explicit schema version and optional clearly labeled sample dataset loader.
- Authentication with `scrypt` password hashing, first-run admin setup claim flow, RBAC checks, and in-memory Bearer HMAC sessions.
- **Sentinel**: SSRF-guarded URL/domain/IP validator, live DNS/TLS inspector, observed evidence vs inferred risk scoring.
- **NeuralCore**: Deterministic feature extraction, standardized centroid anomaly model, precision/recall/F1 evaluation, and model registry.
- **LogHunter**: Multi-format log parser (JSONL, Syslog, CLF, KV), pattern detector, and time-window aggregator.
- **GraphX**: Correlation graph engine computing degree, closeness, betweenness centrality, and connected components.
- **Intel**: IOC management with normalization, deduplication, revision history, CSV/JSON import/export, and STIX 2.1 export.
- **Forensic**: Safe file metadata inspection, cryptographic hashes (SHA-256/SHA-1/MD5), Shannon entropy, magic bytes, and chain-of-custody log.
- **Monitor**: Live runtime health, heap/RSS memory, latency percentiles, error counts, and task queue telemetry.
- **Reporting**: Unified JSON, CSV, and printable PDF/HTML report generator.
- Original dark-theme SVG brand assets (`phantom-logo.svg`, `phantom-banner.svg`, `phantom-architecture.svg`, `phantom-modules.svg`, `phantom-workflow.svg`, `phantom-release.svg`).
- 13-page dark-first cybersecurity console built with React 19, TypeScript, Tailwind CSS v4, and Recharts.
