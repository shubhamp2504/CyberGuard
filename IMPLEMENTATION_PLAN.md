# CyberGuard — Implementation Plan

## 1. Architecture Summary

CyberGuard is a defensive security assessment platform built as a standalone monorepo:

```text
React + TypeScript + Vite (5173)
        |  HTTPS / REST (HttpOnly cookie + CSRF)
        v
Spring Boot API (8088, Java 17)
   |          |
   |          +---- Redis 7 (6379) [Phase 1: connectivity/health; Phase 3+: job queue]
   +--------------- PostgreSQL 16 (5432) [Flyway migrations]
```

Scanner workers (Gitleaks, Trivy/CycloneDX, Semgrep, OWASP ZAP) will run in **isolated containers** starting in Phase 3 — never inside API request threads and never executing untrusted repository code.

## 2. Confirmed Decisions & Assumptions

- **Java Runtime:** Java 17 (matches local `JAVA_HOME` / Maven 3.9.12; Spring Boot 3.4.5 supports Java 17 and 21).
- **Backend Port:** `8088` (avoids collision with existing local process on `8080`).
- **Frontend Port:** `5173` (Vite dev server with `/api` and `/actuator/health` proxy option).
- **Authentication Model:** Server-managed `HttpOnly`, `SameSite=Lax` session cookie (`CYBERGUARD_SESSION`) with Spring Security CSRF protection (`CookieCsrfTokenRepository`). Cookie `Secure` flag is controlled by profile (`false` on local HTTP `dev`, `true` in `prod`).
- **Role Bootstrap:** Public registration always assigns `DEVELOPER` (least-privilege; never auto-`ADMIN`). An optional bootstrap `ADMIN` account is created on startup only when both `CYBERGUARD_BOOTSTRAP_ADMIN_EMAIL` and `CYBERGUARD_BOOTSTRAP_ADMIN_PASSWORD` environment variables are explicitly provided.
- **Database Migrations:** Flyway SQL migrations (`classpath:db/migration`).
- **Optional Integrations Deferred:** Internal staging/lab SSRF allowlist (`AllowlistEntry`) is planned for Phase 2; SonarQube read-only import adapter interface is planned for Phase 3.

## 3. Repository Structure

```text
.
├── CyberGuard_Master_Vibe_Coding_Prompt.md
├── IMPLEMENTATION_PLAN.md
├── README.md
├── docker-compose.yml
├── .env.example
├── .gitignore
├── .github/workflows/ci.yml
├── backend/
│   ├── pom.xml
│   └── src/
│       ├── main/java/com/cyberguard/
│       │   ├── CyberGuardApplication.java
│       │   ├── config/          (Security, CORS, CSRF, OpenAPI, Bootstrap, Web)
│       │   ├── auth/            (Controller, Service, DTOs, RateLimiter)
│       │   ├── user/            (Entity, Role, Repository, DTOs)
│       │   ├── project/         (Entity, Repository, Service, Controller, DTOs)
│       │   ├── dashboard/       (Controller, Service, DTOs)
│       │   ├── audit/           (Entity, Repository, Service)
│       │   └── common/          (GlobalExceptionHandler, ApiError, PageResponse)
│       ├── main/resources/
│       │   ├── application.yml
│       │   ├── application-dev.yml
│       │   ├── application-prod.yml
│       │   └── db/migration/V1__initial_schema.sql
│       └── test/java/com/cyberguard/
└── frontend/
    ├── package.json
    ├── vite.config.ts
    ├── tailwind.config.js
    └── src/
        ├── api/                 (Axios client + CSRF interceptor, domain APIs)
        ├── auth/                (AuthContext, ProtectedRoute)
        ├── components/          (Layout, StatusBadge, StateViews)
        ├── pages/               (Login, Register, Dashboard, Projects, ProjectDetail)
        └── test/
```

## 4. Phase 1 Database Schema (`V1__initial_schema.sql`)

- `roles` (`id`, `name`, `description`) — seeded: `ADMIN`, `SECURITY_ANALYST`, `DEVELOPER`, `READ_ONLY`
- `users` (`id` UUID, `email` unique, `full_name`, `password_hash`, `enabled`, `created_at`, `updated_at`)
- `user_roles` (`user_id`, `role_id`)
- `projects` (`id` UUID, `name`, `description`, `owner_id` FK -> `users`, `repository_reference`, `environment_type`, `archived`, `created_at`, `updated_at`)
- `audit_events` (`id` UUID, `actor_id` nullable FK -> `users`, `actor_email`, `action`, `resource_type`, `resource_id`, `outcome`, `details_json` JSONB, `ip_address`, `created_at`)

Planned future migrations:
- **Phase 2:** `assets` (with `parent_asset_id` for multi-module Maven repos), `authorisation_records`, `allowlist_entries`
- **Phase 3:** `scan_profiles`, `scan_jobs`, `scan_executions`, `scanner_tools`, `findings`, `finding_evidence`
- **Phase 4:** `endpoint_inventory`
- **Phase 6:** `finding_comments`, `remediation_tasks`

## 5. Key Security Risks & Mitigations

| Risk | Mitigation |
| --- | --- |
| **SSRF / DNS rebinding** *(Phase 2/5)* | No scan executes arbitrary URLs. Block localhost, RFC1918, link-local, and cloud metadata IPs by default; allow internal staging only via expiring, admin-approved, audited `AllowlistEntry`. Revalidate resolved IP at connect time and restrict worker egress. |
| **Unsafe scanner execution / command injection** *(Phase 3/5)* | Never run untrusted repository code or pass user input into a shell. Fixed executable paths + validated arg arrays inside CPU/mem/time-limited isolated containers with read-only workspaces. |
| **Auth / CSRF / Session fixation** *(Phase 1)* | BCrypt(12), session ID rotation on login, `HttpOnly` + `SameSite=Lax` + profile-scoped `Secure` cookie, CSRF token validation on state-changing routes, strict CORS allowlist, auth rate limiting. |
| **Broken access control / IDOR** *(Phase 1+)* | Backend `@PreAuthorize` + service-layer ownership checks on every project read/write/delete; `ADMIN` and `SECURITY_ANALYST` have cross-project visibility, `DEVELOPER`/`READ_ONLY` are scoped to their own projects (`READ_ONLY` cannot mutate). |
| **Secret leakage in logs/UI** *(Phase 1+)* | Never log passwords, session IDs, CSRF tokens, or raw secrets. DTOs exclude `password_hash`. Errors return sanitized messages without stack traces. |

## 6. Phased Roadmap

1. **Phase 1 — Foundation *(current)***: Monorepo, Docker Compose (Postgres + Redis), Flyway, auth + RBAC + CSRF, project CRUD with ownership isolation, audit events, dashboard shell, tests, CI, README.
2. **Phase 2 — Assets, Multi-module Hierarchy & Authorisation**: Assets, `parent_asset_id`, authorisation records, SSRF guardrails, expiring staging allowlist.
3. **Phase 3 — Source-code, Secrets & SCA/SBOM Baseline**: Isolated intake, Gitleaks, Trivy (+ optional CycloneDX/OWASP Dependency-Check), Semgrep (Java/JSP/JS/XML/config), optional SonarQube import adapter.
4. **Phase 4 — Endpoint Inventory & API Review**: OpenAPI 3.x import + Spring MVC route extractor + Shiro/HDIV/Spring Security rule inspection.
5. **Phase 5 — Passive Website & Staging Assessment**: TLS/headers/cookies/CORS + passive OWASP ZAP adapter.
6. **Phase 6 — Reporting, Compliance Tags & Remediation**: Assignment, comments, rescan diffs, PDF/CSV export, CWE/OWASP/audit mapping tags.
7. **Phase 7 — Production Hardening**: Threat model review, worker isolation/egress lockdown, observability, backups, retention.
