# CyberGuard

CyberGuard is a defensive security assessment platform that helps teams assess websites, APIs, and source-code repositories they own or are explicitly authorised to test.

> **Current milestone:** Phase 1 — Foundation  
> Implemented: authentication (session cookie + CSRF), RBAC, project CRUD with cross-project isolation, audit logging, PostgreSQL + Redis via Docker Compose, Flyway migrations, health checks, responsive React UI, automated tests, and basic CI.  
> Not yet implemented: asset registration, SSRF allowlist, and real scanner workers (Phases 2–5).

## Prerequisites

- Java **17** (`JAVA_HOME` configured)
- Apache Maven **3.9+**
- Node.js **20+** and npm
- Docker Desktop (for PostgreSQL 16 and Redis 7)

## Quick Start (Windows PowerShell)

### 1. Configure environment (optional for local defaults)

```powershell
Copy-Item .env.example .env
```

Edit `.env` if you want custom database/Redis passwords or a bootstrap `ADMIN` account (`CYBERGUARD_BOOTSTRAP_ADMIN_EMAIL` and `CYBERGUARD_BOOTSTRAP_ADMIN_PASSWORD`, min 12 chars). Public registration always assigns `DEVELOPER`.

### 2. Start PostgreSQL & Redis

```powershell
docker compose up -d
docker compose ps
```

Both services bind to `127.0.0.1` only (`5432` and `6379`).

### 3. Start the Spring Boot backend (port `8088`)

```powershell
cd backend
mvn spring-boot:run
```

Flyway runs `V1__initial_schema.sql` automatically on startup.

- Health check: `http://localhost:8088/actuator/health`
- OpenAPI spec (dev only): `http://localhost:8088/v3/api-docs`
- Swagger UI (dev only): `http://localhost:8088/swagger-ui.html`

### 4. Start the React frontend (port `5173`)

In a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. Vite proxies `/api` and `/actuator` to `http://localhost:8088`.

## Running Tests

### Backend

```powershell
cd backend
mvn test
```

### Frontend

```powershell
cd frontend
npm test
npm run build
```

## Security Design (Phase 1)

- **Auth model:** Server-managed `HttpOnly`, `SameSite=Lax` session cookie (`CYBERGUARD_SESSION`). `Secure` is `false` only in `dev` (`http://localhost`) and `true` in `prod`.
- **CSRF protection:** `CookieCsrfTokenRepository` enforced on all state-changing routes. Fetch token via `GET /api/v1/auth/csrf` and send `X-XSRF-TOKEN`.
- **Password hashing:** BCrypt with strength 12.
- **Session fixation:** Session ID invalidated and rotated on every login.
- **Authorization:** Backend `@PreAuthorize` + service-layer ownership checks. `ADMIN` and `SECURITY_ANALYST` see all projects and the audit log; `DEVELOPER` sees/modifies only owned projects; `READ_ONLY` cannot mutate.
- **Audit logging:** Auth events and project mutations are persisted to `audit_events` without secrets, passwords, or tokens.
- **Rate limiting:** Sliding-window limiter on registration and login endpoints.

## Known Limitations (Phase 1)

- No password reset, MFA, or admin user-management UI yet.
- Rate limiter is in-memory per API instance (move to Redis in Phase 7 for horizontal scaling).
- Redis is connected and health-checked, but job queueing begins in Phase 3.
- No fake/mock security findings are generated; dashboard counts reflect real DB records only.
