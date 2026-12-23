# CyberGuard

CyberGuard is a defensive security posture platform for assessing websites, APIs, and source-code repositories you own or are explicitly authorised to test — including legacy Java/Spring MVC/JSP multi-module monorepos.

> **Status:** **Phases 1–7 complete** (foundation, authorisation & SSRF gate, source/secrets/SCA scanning, OpenAPI & Spring MVC endpoint inventory, passive web assessment + ZAP contract, remediation/compliance tags/PDF & CSV reports, and production hardening).

## Implemented Capabilities

| Phase | Module | Highlights |
| --- | --- | --- |
| **1** | Foundation | Java 17 / Spring Boot 3.4.5, React 18 / TypeScript / Vite / Tailwind, PostgreSQL 16 + Redis 7, Flyway V1–V5, session cookie + CSRF, RBAC, project CRUD, audit log |
| **2** | Assets & Safety Gate | Multi-module parent/child asset hierarchy, authorisation records with evidence & validity window, strict SSRF/DNS-rebinding guard (permanent cloud-metadata block), expiring admin staging allowlist |
| **3** | Source, Secrets & SCA | Zip-slip-safe archive intake, `SecretRedactor`, built-in read-only scanner (tokens, keystores, `web.xml`/`hdiv.xml`/`pom.xml`, SQL concat, DOM sinks), isolated Docker adapters + JSON parsers for Gitleaks, Trivy & Semgrep |
| **4** | Endpoint Inventory | Safe OpenAPI 3.x YAML/JSON import (`SafeConstructor`), legacy Spring MVC source route extractor cross-referenced with `shiro.xml` & `hdiv.xml`, BOLA manual checklist |
| **5** | Passive Web & ZAP | Read-only GET checks with per-hop SSRF redirect validation, TLS cert/protocol inspection, security headers, redacted cookie flags, CORS, info disclosure, rate-limit observation, OWASP ZAP JSON contract adapter |
| **6** | Remediation & Reports | Finding comments, remediation tasks & priority board, rescan diff, CWE/OWASP/audit mapping aids, formula-safe CSV export, Apache PDFBox PDF reports |
| **7** | Production Hardening | Non-root multi-stage Dockerfiles, hardened Nginx headers, `docker-compose.prod.yml`, scan rate limiting, `ADMIN` retention purge API, [SECURITY_HARDENING.md](SECURITY_HARDENING.md) |

## Quick Start (Local Development — Windows PowerShell)

```powershell
# 1. Start PostgreSQL 16 & Redis 7 (bound to 127.0.0.1 only)
docker compose up -d

# 2. Start Backend (port 8088, Flyway runs V1..V5 automatically)
cd backend
mvn spring-boot:run

# 3. Start Frontend (port 5173, proxies /api and /actuator to :8088)
cd frontend
npm install
npm run dev
```

Open **`http://localhost:5173`** (dev Swagger UI: `http://localhost:8088/swagger-ui.html`).

Optional bootstrap admin account: set `CYBERGUARD_BOOTSTRAP_ADMIN_EMAIL` and `CYBERGUARD_BOOTSTRAP_ADMIN_PASSWORD` (min 12 chars) in `.env`. Public sign-up always assigns `DEVELOPER`.

### Optional External Scanner Docker Images

CyberGuard never fabricates results for missing tools — missing images honestly appear as `UNAVAILABLE` / `SKIPPED`. Pull any pinned images you want enabled:

```powershell
docker pull zricethezav/gitleaks:v8.21.2
docker pull aquasec/trivy:0.58.2
docker pull semgrep/semgrep:1.102.0
docker pull ghcr.io/zaproxy/zaproxy:2.15.0
```

## Running Tests & Production Config Check

```powershell
# Backend (unit + integration + parser + SSRF + zip-slip + PDF/CSV)
cd backend && mvn test

# Frontend (Vitest + TypeScript + Vite production build)
cd frontend && npm test && npm run build

# Validate production Compose file
docker compose -f docker-compose.prod.yml config --quiet
```

See [SECURITY_HARDENING.md](SECURITY_HARDENING.md) for threat-model controls, AWS reference architecture, backup/restore commands, retention policy, and remaining enterprise-rollout items.
