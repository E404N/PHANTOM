# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.2.0-preview` | Active |

## Security Architecture Highlights

- **SSRF Defense**: All outbound target inspections validate URL schemes (`http:`/`https:`), resolve hostnames, and reject loopback, private RFC1918, link-local metadata (`169.254.169.254`), and reserved ranges.
- **Authentication**: Passwords are hashed using Node.js `crypto.scrypt` with random 16-byte salts and verified using `crypto.timingSafeEqual`. Sessions use server-signed HMAC-SHA256 Bearer tokens held strictly in client memory.
- **Input & Upload Safety**: Request payloads are validated using Zod schemas. Forensic uploads are strictly size-limited, never executed, and analyzed purely as binary/text buffers in memory.
- **Audit Logging**: Authentication events, indicator mutations, forensic evidence additions, and report generations append structured records to the audit log.

## Reporting a Vulnerability

If you discover a security vulnerability in PHANTOM, please avoid opening a public issue. Contact the maintainers privately with reproduction steps, impact assessment, and any suggested remediation.
