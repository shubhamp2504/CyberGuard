# CyberGuard — Implementation Plan & Current Status

## 1. Architecture Summary

CyberGuard is a defensive security assessment platform built as a standalone monorepo:

```text
React 18 + TypeScript + Vite (5173)  [Route-split lazy chunks]
        |  HTTPS / REST (HttpOnly cookie + CSRF)
        v
Spring Boot 3.4.5 API (8088, Java 17)
   |          |            |
   |          |            +---- Isolated Docker Scanners (Gitleaks, Trivy offline DB,
   |          |                  Semgrep offline YAML, OWASP ZAP passive baseline)
   |          +----------------- Redis 7 (6379) [health + scan queue hook]
   +---------------------------- PostgreSQL 16 (5432) [Flyway V1–V6]
```

Scanner workers run in **isolated containers** with `--network none` for source scans — never inside API request threads and never executing untrusted repository code.

## 2. Confirmed Decisions

- **Java Runtime:** Java 17 (Spring Boot 3.4.5).
- **Backend / Frontend Ports:** `8088` / `5173` (avoids local port `8080` collision).
- **Authentication Model:** Server-managed `HttpOnly`, `SameSite=Lax` session cookie (`CYBERGUARD_SESSION`) + Spring Security CSRF (`CookieCsrfTokenRepository`) + session ID rotation on login. Cookie `Secure` flag is profile-controlled (`false` in local HTTP `dev`, `true` in `prod`).
- **Role Bootstrap:** Public registration always assigns `DEVELOPER` (least privilege). Optional bootstrap `ADMIN` created only when `CYBERGUARD_BOOTSTRAP_ADMIN_EMAIL` and `CYBERGUARD_BOOTSTRAP_ADMIN_PASSWORD` are set.
- **Database Migrations:** Flyway SQL migrations `V1`–`V6` (verified on H2 and PostgreSQL 16).
- **Zero Fake Data:** No fabricated CVSS scores, no fake attack maps, and honest `SKIPPED` / `UNAVAILABLE` status whenever an external tool image or prerequisite is missing.

## 3. Repository Structure

```text
.
├── CyberGuard_Master_Vibe_Coding_Prompt.md
├── IMPLEMENTATION_PLAN.md
├── SECURITY_HARDENING.md
├── USER_MANUAL.md
├── README.md
├── docker-compose.yml / docker-compose.prod.yml
├── .env.example / .gitignore / .github/workflows/ci.yml
├── backend/
│   ├── Dockerfile
│   ├── pom.xml
│   ├── scanners/
│   │   ├── semgrep/cyberguard-rules.yml   (Curated 10-rule offline SAST ruleset)
│   │   └── update-trivy-db.ps1            (Offline Trivy CVE DB volume updater)
│   └── src/main/java/com/cyberguard/
│       ├── auth/           (Auth, CSRF, RateLimiter)
│       ├── user/           (UserAccount, Role, Assignable users query)
│       ├── project/        (Project CRUD + ownership isolation)
│       ├── asset/          (Assets, monorepo parent_asset_id, authorisation, safety gate)
│       ├── allowlist/      (Expiring admin-approved staging SSRF allowlist)
│       ├── security/       (SsrfGuardService, CidrMatcher)
│       ├── scanner/        (SourceIntake, GitSource, Builtin, Gitleaks, Trivy, Semgrep)
│       ├── scan/           (Scan jobs, executions, Redis hook, ScanRateLimiter)
│       ├── endpoint/       (OpenAPI 3.x safe import, Spring MVC + Shiro/HDIV extractor)
│       ├── webscan/        (SSRF-guarded passive web scanner + OWASP ZAP passive runner)
│       ├── finding/        (Findings, assignee visibility, bulk status, FindingGuidanceCatalog)
│       ├── remediation/    (Tasks, comments, user dropdown, bulk assign, board)
│       ├── report/         (Compliance tags, rescan diff, formula-safe CSV, PDFBox PDF)
│       ├── threat/         (CISA KEV cache, sync cooldown, strict StackMatcher)
│       ├── dashboard/      (Executive summary + Attack-Vector Readiness Matrix)
│       ├── audit/          (Immutable audit trail + admin retention purge)
│       └── common/         (GlobalExceptionHandler, ApiError, PageResponse)
└── frontend/
    ├── Dockerfile / nginx.conf
    └── src/pages/          (Lazy-loaded: Dashboard, ThreatIntel, Projects, ProjectDetail,
                             Scans, ScanDetail, Endpoints, Findings, Remediation, Reports,
                             Allowlist, AuditLog, Login, Register)
```

## 4. Database Schema (`V1`–`V6`)

- **V1 (`V1__initial_schema.sql`):** `roles`, `users`, `user_roles`, `projects`, `audit_events`
- **V2 (`V2__assets_authorisation_allowlist.sql`):** `assets` (`parent_asset_id`), `authorisation_records`, `allowlist_entries`
- **V3 (`V3__scans_and_findings.sql`):** `scan_jobs`, `scan_executions`, `findings`
- **V4 (`V4__endpoint_inventory.sql`):** `endpoint_inventory`
- **V5 (`V5__remediation_and_comments.sql`):** `finding_comments`, `remediation_tasks`
- **V6 (`V6__threat_intel_kev.sql`):** `threat_feed_syncs`, `threat_advisories`

## 5. Key Security Controls

| Risk | Mitigation |
| --- | --- |
| **SSRF / DNS rebinding** | Blocks localhost, RFC1918, link-local, and cloud metadata IPs by default; internal staging requires expiring admin-approved `AllowlistEntry`. Revalidated per redirect hop. Hardcoded HTTPS CISA KEV URI with `FOLLOW_REDIRECTS = NEVER`. |
| **Unsafe scanner / Git execution** | Untrusted code is never executed. `ProcessBuilder` arg arrays (no shell), `GIT_TERMINAL_PROMPT=0`, `core.hooksPath=/dev/null`, `protocol.file.allow=never`, HTTPS-only Git URLs with no embedded credentials, strict branch regex, shallow `--depth 1` clone, `--network none` offline containers with bounded buffers & exit-code checks. |
| **Auth / CSRF / Session fixation** | BCrypt(12), session rotation on login, `HttpOnly` + `SameSite=Lax` + profile-scoped `Secure` cookie, CSRF on mutations, auth & scan rate limiting, strict CORS. |
| **Broken access control / IDOR** | `@PreAuthorize` + service-layer ownership checks; assignees can read/comment/update findings explicitly assigned to their email (`LOWER(assignee_email) = LOWER(actor.email)`). |
| **Secret & formula leakage** | `SecretRedactor` masks tokens/passwords/cookies before storage & display; CSV export neutralizes spreadsheet formula injection (CWE-1236). |

## 6. Milestone Status

| Phase | Status | Summary |
| --- | --- | --- |
| **Phase 1 — Foundation** | **Completed** | Monorepo, Postgres/Redis, Flyway `V1`, auth/RBAC/CSRF, audit log, projects, CI |
| **Phase 2 — Assets & Safety** | **Completed** | Multi-module hierarchy, authorisation records, SSRF guard, staging allowlist (`V2`) |
| **Phase 3 — Source / Secrets / SCA** | **Completed** | Zip-slip-safe intake, built-in scanner, offline Gitleaks/Trivy/Semgrep (`V3`) |
| **Phase 4 — Endpoint Inventory** | **Completed** | OpenAPI 3.x import + Spring MVC route extractor with Shiro & HDIV checks (`V4`) |
| **Phase 5 — Passive Web** | **Completed** | Per-hop SSRF-guarded passive web scanner + OWASP ZAP passive container runner |
| **Phase 6 — Reporting & Remediation** | **Completed** | Tasks, comments, compliance tags, rescan diff, PDF/CSV export (`V5`) |
| **Phase 7 — Production Hardening** | **Completed** | Dockerfiles, `nginx.conf`, `docker-compose.prod.yml`, headers, rate limit, retention API |
| **Post-Phase 7 — Product Polish** | **Completed** | Executive dashboard, Attack-Vector Readiness Matrix, CISA KEV Threat Intel (`V6`), `FindingGuidanceCatalog` (OWASP/CWE/ASVS/SLA/Before-After), Git branch scanning, grouped findings, assignee visibility fix, bulk assign/status + user dropdown, route code-splitting |

## 7. Known Optional Future Enhancements

- Encrypted PAT/token storage for private HTTPS Git repositories.
- Optional SonarQube read-only import adapter.
- Tuning `BuiltinSourceHygieneScanner` to skip/downgrade `messages*.properties` i18n bundles and make `MAX_FINDINGS_PER_RULE` configurable.
- Scheduled background CISA KEV refresh (manual Admin sync with 60 s cooldown is active).
- Automated headless browser E2E test suite.
