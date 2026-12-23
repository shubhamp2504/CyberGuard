# CyberGuard — Master Vibe-Coding Prompt

Use this prompt in Cursor, Claude Code, Codex, or another AI coding agent to build **CyberGuard**, a developer-focused security testing platform.

---

## 1. Product vision

Build **CyberGuard**, a full-stack application that helps developers assess the security posture of websites, APIs, and source-code repositories they own or are explicitly authorised to test.

CyberGuard should provide one place to configure assessments, run safe security checks, review evidence, understand risk, track remediation, and export reports.

This is a defensive security product. It is not an exploitation framework and must not attempt to gain unauthorised access, bypass authentication, exfiltrate data, or disrupt targets.

## 2. Core principles

- Build a working, maintainable product—not just a dashboard mock-up.
- Prefer established, reputable security engines over implementing complex scanners from scratch.
- Start with passive and non-destructive checks.
- Require proof of authorisation and explicit scope before any assessment.
- Make every finding explainable: show the check, evidence, impact, confidence, and remediation.
- Avoid false claims. Clearly distinguish confirmed findings, potential issues, and checks that could not be completed.
- Never expose secrets, access tokens, or sensitive scan data in logs or UI.
- Build incrementally. Do not generate the entire application in one giant change.

## 3. Suggested technology stack

### Frontend
- React.js with TypeScript
- Vite
- React Router
- Axios
- Tailwind CSS
- Recharts for charts

### Backend
- Java 21
- Spring Boot
- Spring Security
- Spring Data JPA
- Bean Validation
- REST APIs
- Maven

### Data and background processing
- PostgreSQL for persistent application data
- Redis for job queueing, short-lived state, and caching
- A background worker process for scan execution

### Security engines and integrations
- OWASP ZAP for passive web application analysis
- Semgrep for static source-code analysis (Java, JSP/JSTL, JS/TS, XML, and config files)
- Gitleaks for exposed-secret detection (including config files, commented-out tokens, and keystore artifacts)
- Trivy for dependency, container, filesystem, and configuration vulnerability checks
- CycloneDX Maven plugin and/or OWASP Dependency-Check (optional complement to Trivy for deep Java Maven multi-module SCA, internal JARs, duplicate/EOL libraries, and license risk)
- OpenAPI 3.x parser for importing API specifications
- Spring MVC route/mapping extractor (e.g., JavaParser or Semgrep rule export) for discovering endpoints in legacy codebases without OpenAPI specs
- Optional read-only SonarQube import adapter to ingest existing SAST findings instead of duplicating them

### Deployment and operations
- Docker and Docker Compose for local development
- AWS-ready deployment design
- Structured logs, health checks, metrics, and audit events

Use supported, pinned tool versions. Verify current integration commands and licensing before implementation. Do not assume that every scanner is installed or available in every environment.

## 4. Product modules

### A. Authentication and user management
- Sign-up, sign-in, sign-out, and secure session handling.
- Use **one explicit baseline auth model** across the app (recommended default: server-managed `HttpOnly`, `SameSite`, `Secure` session cookie with Spring Security CSRF protection for the browser UI; add short-lived, scoped API tokens only if headless/CI clients are required). Confirm before switching to JWT.
- Role-based access: Admin, Security Analyst, Developer, and Read-only.
- Hash passwords using a strong password hashing algorithm.
- Protect APIs with Spring Security.
- Apply authorization checks on the backend, not only in the frontend.
- Add audit records for important user actions.

### B. Projects and authorised targets
Users can create projects (including **multi-module repositories** where a parent project tracks sibling modules and shared internal libraries as linked assets) and register:
- Websites and web applications (including internal staging environments).
- APIs (OpenAPI-documented or source-discovered).
- Source-code repositories and Maven/Node modules.
- Container images or configuration bundles, where supported.

For every target, store:
- Project and target name (plus optional parent module relationship).
- Target type.
- Canonical URL or repository reference.
- Owner/contact.
- Authorisation status and evidence/reference.
- Approved scope, exclusions, and allowed test methods.
- Assessment window, if applicable.
- Created and updated timestamps.

**Safety gate:** No scan may start unless the target is registered, marked as authorised, and passes server-side scope validation. Do not accept arbitrary URLs from scan requests. Prevent access to localhost, private/internal IP ranges, cloud metadata endpoints, and other restricted destinations **by default**. For legitimate pre-release testing of internal apps, support an **admin-managed staging/lab allowlist** (exact hostnames/CIDRs, linked authorisation reference, expiry date, and audit logging) without ever enabling unrestricted private-network access. Revalidate DNS and resolved IP addresses at connection time to reduce DNS-rebinding and SSRF risks. Apply strict egress network controls to scanner workers.

### C. Website security assessment
Start with safe, passive checks:
- HTTPS availability and certificate validity information.
- HTTP-to-HTTPS redirect behaviour.
- Security headers such as Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, Referrer-Policy, and frame protection.
- Cookie attributes: Secure, HttpOnly, and SameSite.
- CORS configuration review.
- Information disclosure through response headers.
- Basic TLS configuration observations, using a trusted library or scanner.
- Passive OWASP ZAP findings.

Do not perform destructive tests, brute force, denial-of-service, credential attacks, or exploit attempts. Active checks must be disabled by default and require a separate, explicit, authorised lab configuration.

### D. API security assessment and endpoint inventory
Support both specification-driven and legacy spec-less applications:
- Import an OpenAPI 3.x JSON or YAML document.
- Parse and list API paths, methods, parameters, request bodies, and declared security schemes.
- For **legacy/spec-less Java apps** (e.g., Spring MVC without Swagger/OpenAPI), provide a source-based route extractor that discovers controller mappings (`@RequestMapping`, `@GetMapping`, `@PostMapping`, `@RestController`, `@ResponseBody`) and cross-references available security config files (e.g., Spring Security, Apache Shiro filter chains, HDIV exemptions). Clearly label these as *source-derived inventory* rather than verified runtime behavior.
- Identify endpoints with missing, overly broad (`anon` / permitAll), or inconsistent authentication declarations.
- Review CORS and relevant HTTP response headers in permitted test environments.
- Check for missing rate-limit-related response headers, but label this as an observation—not proof that rate limiting is absent.
- Validate TLS and safe HTTP behaviour.
- Compare documented security requirements across endpoints.
- Provide a manual review checklist for access-control risks such as broken object-level authorisation (BOLA/IDOR). Do not claim to prove these issues without authorised test evidence.

### E. Source-code, secrets, and supply-chain assessment
- Accept a repository URL or a user-uploaded source archive (supporting multi-module Maven monorepos).
- Prefer a read-only checkout or isolated temporary workspace.
- Integrate **Gitleaks** for exposed-secret detection across source, config, `.properties` files, and commented-out credentials (plus inventory flags for embedded keystores/certificates such as `.pfx`, `.jks`, `.p12`, `.pem`).
- Integrate **Semgrep** for supported static-analysis rules covering **Java** (including legacy Spring MVC, Apache Shiro, HDIV, JAX-RPC/JAXB/SOAP), **JSP/JSTL**, **JavaScript/TypeScript**, **XML descriptors** (`web.xml`, Spring XMLs), and environment `.properties` configs.
- Integrate **Trivy** (and optionally **CycloneDX** / **OWASP Dependency-Check** for deep Java Maven trees) for dependency, SBOM, container, and configuration checks — including vendored legacy frontend libraries (e.g., `bower_components`, static JS), internal module JARs, duplicate/conflicting library versions, EOL frameworks, and restrictive license alerts (e.g., AGPL).
- Optionally provide a read-only **SonarQube import adapter** so teams already running SonarQube can consolidate findings in CyberGuard rather than duplicating analysis.
- Detect and report patterns such as SQL string concatenation in `JdbcTemplate`/native queries, unsafe file-upload handling (`MultipartFile`, path traversal, zip-slip, PDF/Office parsing), unsafe deserialization, XXE, risky command execution, weak cryptographic choices, insecure session/cookie/profile flags (`dev` profile active, missing `Secure` cookie flag, broad validator bypasses), unsafe DOM sinks (`eval`, `innerHTML`, `document.write`) / unescaped JSP output, and hardcoded secrets where supported by reliable rules.
- Never execute untrusted repository code.
- Do not print discovered secrets. Mask evidence and provide file path and line number where safe.

### F. Scan orchestration
- Create a scan job with a unique ID.
- Validate user permission, target authorisation, scope, and scan profile.
- Queue the job in Redis.
- A worker claims the job and runs only the approved checks.
- Capture scanner output in a controlled format.
- Normalize results into a common finding model.
- Store scan status, timestamps, tool versions, and summary.
- Support queued, running, completed, failed, and cancelled states.
- Implement timeouts, resource limits, retry rules, concurrency limits, and cancellation.
- Ensure duplicate requests do not accidentally launch duplicate scans.
- Keep workers isolated from the application database and sensitive credentials wherever possible.
- Do not expose raw scanner command execution to ordinary users.

### G. Findings and risk management
Each finding should include:
- Title and concise description.
- Category and affected asset/endpoint/file.
- Severity: Critical, High, Medium, Low, Informational.
- Confidence: High, Medium, Low.
- Evidence, safely redacted.
- Detection source and rule/check identifier.
- First seen and last seen.
- Status: Open, Accepted Risk, False Positive, In Progress, Fixed, Reopened.
- Impact and practical remediation guidance.
- References such as relevant OWASP guidance or scanner rule documentation.

Do not invent CVSS scores. If a score is available from a trusted source, store its version and source. Otherwise, use a transparent internal risk rubric and explain it.

### H. Dashboard and reporting
Create a clean, responsive security dashboard with:
- Total projects and authorised assets.
- Recent assessments and scan status.
- Findings by severity.
- Findings by category and asset.
- Trend over time.
- Top remediation priorities.
- Scan detail page with evidence and remediation.
- Filters for project, asset, severity, status, category, and date.
- Export to PDF and CSV.
- Optional compliance/checklist mapping tags (e.g., CWE, OWASP Top 10, internal VAPT / CERT-In / STQC review tags) to aid audits — clearly marked as mapping aids, not formal certification.
- A report summary that clearly states scan scope, date, tools and versions, checks performed, limitations, and findings.

### I. Remediation workflow
- Assign a finding to a user.
- Add comments and remediation notes.
- Set due dates and priority.
- Track status changes.
- Allow a rescan to determine whether a finding is still present.
- Preserve finding history and audit events.

## 5. High-level architecture

```text
React + TypeScript UI
        |
        | HTTPS / REST
        v
Spring Boot API
  |       |        |
  |       |        +---- PostgreSQL
  |       |
  |       +------------- Redis job queue
  |                          |
  |                          v
  |                    Isolated scan workers
  |                      |    |    |    |
  |                      v    v    v    v
  |                     ZAP Semgrep Gitleaks Trivy
  |                      |
  |                      v
  +--------------- Result normalisation
                             |
                             v
                       PostgreSQL
                             |
                             v
                    Dashboard and reports
```

The API should orchestrate work, not run long scans in request threads. Workers should run in isolated containers with restricted network egress, CPU, memory, filesystem access, and execution time.

## 6. Initial data model

Design and document entities such as:

- User
- Role
- Project
- Asset
- AuthorisationRecord
- ScanProfile
- ScanJob
- ScanExecution
- ScannerTool
- Finding
- FindingEvidence
- FindingComment
- RemediationTask
- AuditEvent

Use UUID identifiers where suitable. Include created_at, updated_at, and ownership fields. Define relationships, indexes, uniqueness constraints, retention rules, and migrations. Avoid storing raw secrets or unnecessary sensitive content.

## 7. REST API design

Design versioned endpoints such as:

```text
POST   /api/v1/auth/register
POST   /api/v1/auth/login
POST   /api/v1/projects
GET    /api/v1/projects
GET    /api/v1/projects/{projectId}
POST   /api/v1/projects/{projectId}/assets
GET    /api/v1/projects/{projectId}/assets
POST   /api/v1/assets/{assetId}/authorisation
POST   /api/v1/assets/{assetId}/openapi/import
POST   /api/v1/scans
GET    /api/v1/scans/{scanId}
POST   /api/v1/scans/{scanId}/cancel
GET    /api/v1/findings
GET    /api/v1/findings/{findingId}
PATCH  /api/v1/findings/{findingId}
POST   /api/v1/findings/{findingId}/comments
POST   /api/v1/findings/{findingId}/remediation
GET    /api/v1/reports/{scanId}
GET    /api/v1/audit-events
```

Use DTOs, validation, consistent error responses, pagination, filtering, and OpenAPI documentation. Never expose persistence entities directly.

## 8. UI pages

Build these pages:
1. Login and registration.
2. Main dashboard.
3. Project list and project details.
4. Asset registration and authorisation.
5. OpenAPI import and endpoint inventory.
6. New assessment wizard with scope and safe scan profile.
7. Scan progress and execution details.
8. Findings list and finding detail.
9. Remediation board.
10. Reports and export.
11. User and role administration.
12. Audit log and application settings.

Use a professional, accessible interface. A dark security-themed visual style is acceptable, but readability and clear status communication matter more than decoration. Include loading, empty, error, and permission-denied states.

## 9. Security requirements for CyberGuard itself

Treat CyberGuard as a security-sensitive application:
- Validate and normalize all user input.
- Defend against SSRF, path traversal, command injection, SQL injection, XSS, CSRF, and insecure deserialization.
- Use parameterized database queries.
- Avoid shell command construction from user input. Use safe process APIs with fixed executable paths and validated arguments.
- Store secrets in a secret manager in production; use environment-based local configuration for development.
- Never commit credentials, tokens, private keys, or real scan evidence.
- Apply least-privilege IAM and database permissions.
- Encrypt traffic and sensitive stored data.
- Set secure cookie/session options.
- Add rate limits to authentication and scan-creation endpoints.
- Use CSRF protection where cookie-based authentication is used.
- Apply strict CORS allowlists.
- Redact sensitive data from logs and reports.
- Keep dependencies and scanner images updated.
- Add audit logging for authorisation changes, scan starts, cancellations, exports, and role changes.
- Provide data retention and deletion controls.

## 10. Testing strategy

Create:
- Backend unit tests for services, validation, scope checks, and risk classification.
- Backend integration tests for REST APIs and persistence.
- Frontend component and workflow tests.
- Contract tests for scanner adapters using mocked outputs.
- Tests for malicious URL and SSRF protections.
- Tests for role-based access and cross-project data isolation.
- Tests for job retries, cancellation, timeouts, and duplicate submissions.
- End-to-end tests using intentionally vulnerable local training applications only.

Never use real third-party systems as test targets without explicit written authorisation.

## 11. Development phases

Work in these phases and keep the application runnable after each phase.

### Phase 1 — Foundation
- Inspect the environment and available tools.
- Create repository structure.
- Set up React, Spring Boot, PostgreSQL, Redis, and Docker Compose.
- Add health checks, configuration profiles, migrations, and basic CI.
- Build login, project CRUD, and responsive dashboard shell.
- Add tests.

### Phase 2 — Assets, multi-module hierarchy, and authorisation
- Add asset registration (including parent project / child module links for monorepos).
- Implement authorisation records and scope validation.
- Add restricted-target/SSRF protections and admin-managed staging/lab allowlist (with expiry and audit events).
- Add audit events.
- Test all security gates before allowing scan jobs.

### Phase 3 — Source-code, secrets, and SCA/SBOM baseline (highest early ROI)
- Add isolated repository/archive intake (no untrusted code execution).
- Integrate **Gitleaks** (secrets, commented tokens, embedded keystore flags), **Trivy** (with optional CycloneDX/OWASP Dependency-Check adapter for Maven multi-module & vendored JS), and **Semgrep** (Java, JSP/JSTL, JS/TS, XML, `.properties` rules).
- Redact secrets, distinguish confirmed vs potential findings, and normalize results into findings.
- Add scan progress, history, and detail pages.
- Optionally add a read-only SonarQube import adapter interface.

### Phase 4 — Endpoint inventory and API review
- Import and validate OpenAPI 3.x documents.
- Add a Spring MVC source-based route extractor for legacy spec-less codebases (plus Shiro/HDIV/Spring Security rule inspection where available).
- Build unified endpoint inventory (clearly marking OpenAPI-declared vs source-derived routes).
- Add documented/configured authentication consistency checks and API security review limitations.

### Phase 5 — Passive website and staging assessment
- Implement passive website checks for HTTPS/TLS, redirect behaviour, security headers, cookies (`Secure`, `HttpOnly`, `SameSite`), and CORS against authorised staging/lab targets.
- Integrate passive OWASP ZAP adapter.
- Use local test fixtures and an intentionally vulnerable training app.

### Phase 6 — Reporting, compliance tags, and remediation
- Add finding assignment, comments, status tracking, and rescan comparison.
- Add PDF/CSV reports with optional CWE/OWASP/audit checklist mapping tags.
- Add risk summaries, license/EOL summaries, and remediation priorities.

### Phase 7 — Production hardening
- Review threat model and abuse cases.
- Harden worker isolation and egress controls.
- Add observability, backups, retention, dependency updates, and deployment documentation.
- Run the full test suite and security checks.

## 12. Instructions to the coding agent

Before writing application code:

1. Inspect the current repository and available runtime.
2. State any assumptions, confirm the authentication model (default: HttpOnly session cookie + CSRF), and identify missing decisions (including whether an internal staging lab allowlist or SonarQube import is needed).
3. Propose the architecture, repository structure, database schema, and implementation plan.
4. Identify security risks, especially SSRF and unsafe scanner execution.
5. Create a short `IMPLEMENTATION_PLAN.md`.

Then implement **Phase 1 only**. Do not silently skip tests, replace real functionality with fake success responses, or claim an integration works before verifying it.

For each phase:
- Explain the files changed.
- Explain how to run the feature locally.
- Add or update tests.
- Run the relevant tests and report actual results.
- List limitations and unfinished work.
- Wait for review before starting the next phase.

If a scanner integration is not available, create a clearly labelled adapter interface and a test double. Do not present mocked results as real scan findings.

## 13. Definition of done for the first milestone

Phase 1 is complete only when:
- The frontend starts successfully.
- The Spring Boot backend starts successfully.
- PostgreSQL and Redis start through Docker Compose.
- Database migrations run.
- A user can register and log in.
- A user can create and view projects.
- Backend authorization is enforced.
- Health checks work.
- Automated tests pass, with results reported accurately.
- Setup instructions are documented in the README.

**Start now by inspecting the repository, proposing the architecture and implementation plan, and implementing Phase 1 only.**
