# Observability Guide

## Health Endpoints

- `GET /api/v1/health`: Summary health payload (`status`, `version`, `uptimeSeconds`, `schemaVersion`).
- `GET /api/v1/health/live`: Lightweight container liveness probe.
- `GET /api/v1/health/ready`: Readiness probe verifying persistent datastore accessibility (`200` or `503`).

## Prometheus Metrics

- `GET /api/v1/metrics` (requires `admin` or `analyst` Bearer token):
  - `phantom_uptime_seconds`
  - `phantom_http_requests_total`
  - `phantom_http_errors_total`
  - `phantom_memory_rss_bytes`
  - `phantom_indicators_total`
  - `phantom_logs_total`

## Logging & Audit Trail

- Security-sensitive events (auth setup, logins, denied RBAC checks, Sentinel scans, IOC changes, forensic inspections, report exports, settings updates) are appended to the structured audit log with `requestId`, `actor`, `action`, `resource`, and `outcome`.
- Passwords, tokens, and raw uploaded log contents are never printed to stdout.
