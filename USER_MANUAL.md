# CyberGuard — Simple User Manual (Beginner's Guide)

Welcome to **CyberGuard**!  
Think of CyberGuard as a **safety check-up clinic for your software** — it inspects your code, configuration files, web pages, and APIs for common security mistakes, shows you **where** issues live, **why** they matter, **how to fix them** (with Before/After code examples), lets you **assign teams in bulk**, tracks **active real-world cyber threats (CISA KEV)**, and exports clean **PDF or Excel (CSV) reports**.

> **Important Promise:** CyberGuard is **100% defensive and safe**. It **never hacks**, never breaks running websites, never runs your uploaded code, never invents fake CVSS scores or fake attack maps, and always **hides (redacts)** discovered passwords or secret keys.

---

## 1. Opening CyberGuard

- **Dashboard (browser):** `http://localhost:5173`
- **Backend API:** `http://localhost:8088`
- **If starting locally (PowerShell):**
  1. `docker compose up -d` *(starts PostgreSQL and Redis)*
  2. `cd backend` then `mvn spring-boot:run` *(or run the built JAR on port `8088`)*
  3. `cd frontend` then `npm run dev` *(starts the website on port `5173`)*

---

## 2. Creating Your Account & User Roles

1. Open **`http://localhost:5173`**. Click **Create one** to sign up (password must be at least 10 characters).
2. New accounts start as **`DEVELOPER`**.

| Role | What it means in plain English |
| --- | --- |
| **DEVELOPER** | Manages **their own** projects, runs scans, sees findings on their projects **and any findings assigned to them** by someone else, updates statuses, and exports reports. |
| **READ_ONLY** | Read-only access to assigned/owned projects and reports. |
| **SECURITY_ANALYST** | Sees **all** projects across the team, views **Audit Log** and **Staging Allowlist**, can assign findings to any user. |
| **ADMIN** | Full control — everything above **plus** syncing the **CISA KEV Threat Feed**, managing **Staging Allowlist**, and purging old audit logs. |

---

## 3. Quick 5-Minute Walkthrough

1. **Create a Project** → Sidebar → **Projects & Assets** → **New Project** (optionally add your HTTPS Git repo URL — CyberGuard auto-fills it on the Scans page!).
2. **Register an Asset** → Inside your project, add a `REPOSITORY`, `MODULE` (supports parent/child monorepo modules!), `WEBSITE`, or `API`.
3. **Authorise the Asset** → Click **Authorise / Revoke** → pick `AUTHORISED` → record the approval reference & approver name. *(No scan can run without written approval.)*
4. **Run a Scan** → Sidebar → **Scans (Source & Web)** → choose **`Git Branch`** (paste HTTPS URL → **Load Branches** → pick branch → **Scan Branch**) **OR** **`Upload ZIP`** (upload `.zip`, max 500 MB).
5. **Triage, Assign & Report** → Open **Findings** (group **By File** or **By Rule**, read Before/After fixes, select multiple checkboxes to assign/update in bulk) → track progress on **Remediation Board** → download **PDF / CSV** under **Reports & Export**.

---

## 4. Guide to Every Page

### 🏠 1. Dashboard (`/` — Security Posture Overview)
Live metrics straight from PostgreSQL (never fake numbers):
- **Critical Alert Banner** (appears automatically when critical issues exist → click **Triage Critical**).
- **5 KPI Cards:** Projects, Authorised Assets (`X / Y` coverage), Open Findings, Endpoint Surface, and Scans & Fixes (`%` remediated).
- **Interactive Charts:** Open Findings by Severity (donut — click any tier to filter Findings) and Exposure by Category (bar chart).
- **Attack-Vector Readiness Matrix:** Maps *your* real findings & endpoints to 8 real-world attack techniques (`Credential & Token Theft`, `SQL Injection`, `XSS & DOM Injection`, `Broken Access / BOLA`, `Parameter Tampering`, `Session & Transport`, `EOL & Legacy Libraries`, `Unsafe APIs & Debug Config`) with **`EXPOSED`**, **`REVIEW`**, or **`CLEAR`** badges and exact drill-down links.
- **Active Exploited Threats (CISA KEV):** Shows total active CVEs, primary stack matches, ransomware-used count, and newest advisories (with one-click **Sync** for Admins).
- **Priority Open Findings, Endpoint Auth Posture, Finding Lifecycle, Recent Assessments, Platform Health (`UP`),** and **Quick Actions**.

---

### 📡 2. Threat Intel (KEV) (`/threat-intel`)
Tracks **real actively exploited vulnerabilities** from the official **CISA Known Exploited Vulnerabilities (KEV)** catalog, cached inside PostgreSQL so it works even offline!
- **Admins** click **Sync Threat Feed** to pull updates (60-second cooldown; skips unnecessary re-writes if already up to date).
- **Primary Stack Matching:** Flags advisories whose **vendor, product, or title** matches Java/Spring/Apache/Tomcat/Shiro/Log4j/Jackson/Oracle/WebLogic/Redis/PostgreSQL/Nginx/OpenSSL/Jenkins/iText/Node.js/OpenSSH.
- **Filters:** Search by CVE/vendor/product, toggle **Stack matches only** and **Known ransomware use**.
- Click any CVE to read the description, recommended mitigation, CWE tags, and official **`https://`** vendor/NVD advisory links.

---

### 📁 3. Projects & Assets (`/projects`)
- Organize projects and multi-module assets (`parent_asset_id`).
- Record approvals (**Authorise / Revoke** + **History**) and run the **Safety Check** (`ALLOWED` / `BLOCKED`) before scanning.

---

### 🔍 4. Scans (Source & Web) (`/scans`)
#### Scanner Engine Status
- **`CYBERGUARD_BUILTIN`** & **`CYBERGUARD_PASSIVE_WEB`** — Always **`READY`**.
- **`GITLEAKS`**, **`TRIVY`**, **`SEMGREP`** — Isolated offline Docker containers (`--network none`).
  - **Refreshing offline Trivy CVE DB (optional):** Run `backend\scanners\update-trivy-db.ps1` periodically in PowerShell.
  - **Offline Semgrep Rules:** Stored in `backend\scanners\semgrep\cyberguard-rules.yml` (10 Java/Spring/JS/XML rules).
- **`OWASP_ZAP_PASSIVE`** — Passive-only baseline container runner (requires `ghcr.io/zaproxy/zaproxy:2.15.0` pulled locally).

#### Scanning a Git Branch (No Zipping Needed!)
1. Pick **`Git Branch`** mode inside **Launch Source Scan**.
2. Select an `AUTHORISED` source/module asset (auto-fills the project's repo URL if configured).
3. Enter the public HTTPS Git repository URL and click **Load Branches**.
4. Pick your branch from the dropdown (e.g., `main`, `develop`, `release/v2`), pick checks (`SAST`, `SECRETS`, `SCA`, `SBOM`), and click **Scan Branch**.
*(Safety: only HTTPS URLs without embedded passwords are accepted; shallow `--depth 1` clone; `.git` stripped; workspace deleted after completion.)*

#### Uploading a `.zip` Archive
Switch to **`Upload ZIP`**, choose a `.zip` (max 500 MB), pick checks, and click **Start ZIP Scan**.

#### Passive Web / Staging Check
Select an `AUTHORISED` `WEBSITE` or `API` asset → **Start Passive Web Check** (gentle read-only GET checks for HTTPS/TLS, security headers, redacted cookies, CORS, and info disclosure).

---

### 🗺️ 5. Endpoint Inventory (`/endpoints`)
Maps every URL/route into your app via **OpenAPI 3.x (JSON/YAML)** import or **Spring MVC `.zip` discovery** (cross-checks `shiro.xml` and `hdiv.xml`):
- Badges: `DECLARED`, `ANON_OR_PUBLIC`, `MISSING`, `HDIV_EXEMPTION`, `BOLA_MANUAL_REVIEW`.

---

### ⚠️ 6. Findings & Remediation Playbooks (`/findings`)
Built so teams can immediately see **where** issues live and fix/assign them cleanly without typos:
- **View Modes:**
  - **`By File`** *(default)* — Groups all issues inside the same file together with count, highest severity, and exact line numbers.
  - **`By Rule`** — Groups identical rules (e.g., all `CG-SECRET-PROPERTY` hits) so you can triage them together.
  - **`List`** — Flat chronological view.
- **Quick Chips & Filters:** **`All Visible`**, **`Assigned to Me`**, **`Unassigned`**, plus **Severity**, **Category**, **Status**, and **Rule keyword** (`SQL`, `DOM`, `HDIV`).
- **Bulk Assign & Bulk Status (No Free-Text Typos!):**
  - Check individual rows, click a group checkbox to select a whole file/rule, or click **Select all**.
  - In the sticky bar at the top, pick an assignee from the **real user dropdown**, pick **Priority (`P1`–`P4`)**, optional **Due Date**, and click **Assign (N)** — OR pick a status (e.g., `FALSE_POSITIVE`) and click **Apply Status**.
- **Rich Playbooks (click any finding title):**
  - **What was detected** + **Why this matters** (risk / attack scenario)
  - **Redacted Evidence**
  - **Before (Noncompliant) → After (Compliant Fix)** code blocks
  - **How to Verify the Fix** checklist
  - **SLA Target pill** (`7d` Critical, `30d` High, `90d` Medium, `180d` Low)
  - **Standards & Official References** (CWE, OWASP Top 10, ASVS, clickable MITRE/OWASP links)
  - **Assign Task (User Dropdown)** & **Notes & Comments**

---

### ✅ 7. Remediation Board (`/remediation`)
4-column board (`P1_CRITICAL` → `P4_LOW`):
- Toggle **`All Visible`** or **`Assigned to Me`**.
- **Both project owners AND assignees** can see assigned items, view exact `file:line`, click through to the playbook, and **update status right on the card**.

---

### 📄 8. Reports & Export (`/reports`)
Pick any completed or partial scan to inspect severity totals, rescan diff (New / Persisting / Resolved), honest tool limitations, compliance tags, and download **Export PDF** or **Export CSV** (redacted & Excel formula-safe).

---

### 🛡️ 9. Staging Allowlist (`/allowlist`) & 📜 10. Audit Log (`/audit-events`)
*(Visible to `ADMIN` & `SECURITY_ANALYST`.)*
- **Staging Allowlist:** Temporarily allow internal staging hostnames/CIDRs with ticket reference & expiry (cloud metadata IPs are always blocked).
- **Audit Log:** Records logins, approvals, scans, KEV syncs, bulk assignments, status changes, and report exports (never passwords or tokens).

---

## 5. Quick FAQ

- **Why didn't an assigned developer see issues before?** Fixed! Developers now see all findings on projects they own **plus** any finding explicitly assigned to their email on **Findings** (`Assigned to Me`) and **Remediation Board**.
- **Why does a scan say `PARTIAL`?** One optional tool was `SKIPPED` or unavailable (for example, `OWASP_ZAP_PASSIVE` if its Docker image isn't pulled yet). All completed scanners reported real results.
- **How do I update the offline Trivy CVE database?** Run `backend\scanners\update-trivy-db.ps1` when you have internet access; scans themselves always run with `--network none`.
- **Where should secrets/tokens go?** Rotate exposed secrets first, move them to environment variables or a secret vault, re-scan to confirm removal, and only then mark **`FIXED`**.
