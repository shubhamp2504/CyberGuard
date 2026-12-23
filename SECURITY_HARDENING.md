# CyberGuard — Security Hardening & Operations Guide

## 1. Threat Model & Implemented Controls

| Threat / Abuse Case | Mitigation Implemented | Verification |
| --- | --- | --- |
| **SSRF / DNS Rebinding / Metadata Theft** | Default-deny for `localhost`, RFC1918, loopback, link-local, obfuscated decimal/hex/octal IPs, and dual-record DNS answers. Cloud metadata IPs (`169.254.169.254`, `metadata.google.internal`, etc.) are **permanently blocked** even if allowlisted. Redirect auto-follow is disabled; every redirect hop re-runs `SsrfGuardService`. | `SsrfGuardServiceTest`, `PassiveWebScannerTest` |
| **Unauthorised Scanning** | Every scan job enforces `AUTHORISED` status, validity window, and allowed test methods via `AssetService.evaluateSafetyGate`. Denials write `SCAN_GATE_BLOCKED` audit events. | `AssetAuthorisationAndAllowlistIntegrationTest`, `ScanAndFindingIntegrationTest` |
| **Zip-Slip / Zip Bomb / Local Path Traversal** | `SourceIntakeService` validates canonical extraction paths inside the temp workspace, caps uploads at 50 MB / 200 MB extracted / 25k entries, and deletes temp workspaces in `finally`. Local filesystem scanning is **disabled by default** (`cyberguard.scanner.allowed-local-roots` empty). | `SourceIntakeServiceTest` |
| **Unsafe Scanner Execution / Command Injection** | Untrusted repository code is never executed. Docker adapters use fixed `ProcessBuilder` argument lists (zero shell), `--network none`, `:ro` mounts, memory/CPU caps, and timeouts. | `DockerCliScannerAdapter`, `Gitleaks/Trivy/SemgrepDockerAdapter` |
| **YAML Deserialization RCE** | `OpenApiImportParser` uses SnakeYAML `SafeConstructor` with alias limits and duplicate-key rejection. | `OpenApiImportParserTest` (`!!javax.script.ScriptEngineManager` rejected) |
| **CSV Formula Injection (CWE-1236)** | `ReportService.csvCell` prefixes `=`, `+`, `-`, `@`, and `\t` cells with `'`. | `ReportExportTest` |
| **Secret Exposure in DB / Logs / Reports** | `SecretRedactor` masks Sonar/AWS/GitHub/JWT tokens, property credentials, cookie values, and PEM blocks before persistence or export. | `SecretRedactorTest`, `BuiltinSourceHygieneScannerTest`, `PassiveWebScannerTest` |
| **Auth / CSRF / Session Fixation / Abuse** | BCrypt(12), session rotation on login, `HttpOnly` + `SameSite=Lax` + prod-`Secure` cookie, CSRF enforced on all state-changing routes, auth & scan rate limiters, strict CORS allowlist. | `AuthAndProjectIntegrationTest`, `HardeningTest` |
| **Broken Access Control / IDOR** | Backend `@PreAuthorize` + service-layer ownership checks on projects, assets, scans, endpoints, findings, comments, remediation tasks, reports, allowlist, audit log, and retention purge. | Integration tests across Phases 1–6 |
| **Container & Web Hardening** | Non-root `cyberguard` / `nginx` runtime users, `read_only: true`, `no-new-privileges:true`, `internal: true` data network, CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Permissions-Policy`, `X-Permitted-Cross-Domain-Policies: none`, `server_tokens off`. | `backend/Dockerfile`, `frontend/Dockerfile`, `frontend/nginx.conf`, `docker-compose.prod.yml` |

## 2. Production Deployment (Docker Compose / AWS Blueprint)

### Local Production-Style Validation
```powershell
docker compose -f docker-compose.prod.yml config --quiet
```

Required environment variables (never commit real values):
- `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`
- `REDIS_PASSWORD`
- `CORS_ALLOWED_ORIGINS` (exact HTTPS origin, e.g. `https://cyberguard.internal.org`)
- `CYBERGUARD_COOKIE_SECURE=true`
- Optional: `CYBERGUARD_BOOTSTRAP_ADMIN_EMAIL` & `CYBERGUARD_BOOTSTRAP_ADMIN_PASSWORD` (min 12 chars)

### AWS Reference Architecture
- **Frontend:** S3 + CloudFront (or ECS Fargate behind ALB with ACM TLS 1.2+/1.3 & WAF)
- **Backend API:** ECS Fargate private subnet, least-privilege IAM task role, Secrets Manager injection for DB/Redis creds
- **Data:** Amazon RDS PostgreSQL (encrypted at rest, Multi-AZ, automated backups) + ElastiCache Redis (TLS + AUTH enabled)
- **Scanner Workers (future scale-out):** Separate ECS tasks / isolated VPC subnet with **no DB credentials**, strict egress security groups / NAT firewall, and ephemeral read-only EBS volumes

## 3. Backup, Restore & Retention

```bash
# Logical backup (encrypt output before storing offsite)
pg_dump -h <host> -U cyberguard -Fc cyberguard > cyberguard_$(date +%F).dump

# Restore into clean database
pg_restore -h <host> -U cyberguard -d cyberguard --clean --if-exists cyberguard_YYYY-MM-DD.dump
```

**Audit Retention API (`ADMIN` only):**
```text
POST /api/v1/admin/retention/purge?olderThanDays=180
```
Minimum allowed retention window is **30 days** to preserve incident forensics. Every purge writes a `RETENTION_PURGE_EXECUTED` audit record.

## 4. Known Remaining Items Before Full Enterprise Rollout

1. **Distributed rate limiting:** Move `AuthRateLimiter` and `ScanRateLimiter` from in-memory maps to Redis before running >1 backend replica.
2. **External scanner images & offline Semgrep rules:** Pull pinned images (`gitleaks`, `trivy`, `semgrep`, `zaproxy`) and mount a curated offline Semgrep rule directory (e.g., Spring MVC / Shiro / HDIV / JSP rules).
3. **OWASP ZAP container execution:** Complete isolated egress-restricted worker runner (currently honest `SKIPPED` + tested JSON contract parser).
4. **Enterprise identity:** Add SSO/OIDC/MFA and admin user-role management UI if required by organizational policy.
5. **Dev dependency audit:** Upgrade `vitest` / `jsdom` major versions (5 dev-only advisories; 0 runtime vulnerabilities in the production bundle).
6. **PostgreSQL Testcontainers CI:** Add a real PostgreSQL container test job alongside H2 unit/MockMvc tests.
