# CyberGuard — Simple User Manual (Beginner's Guide)

Welcome to **CyberGuard**!  
Think of CyberGuard as a **safety check-up clinic for your software** — it inspects your code, configuration files, web pages, and APIs for common security mistakes, shows you **what is wrong**, **why it matters**, and **how to fix it**, and lets you download a clean **PDF or Excel (CSV) report**.

> **Important Promise:** CyberGuard is **100% defensive and safe**. It **never hacks**, never breaks running websites, never runs your uploaded code, and always **hides (redacts)** discovered passwords or secret keys so they are never leaked.

---

## 1. Before You Start (Opening CyberGuard)

Make sure the app is running (ask your tech lead if it isn't started yet):
- **Website (where you click & work):** `http://localhost:5173`
- **If running locally on Windows (PowerShell):**
  1. `docker compose up -d` *(starts the database and queue)*
  2. `cd backend` then `mvn spring-boot:run` *(starts the brain/API on port `8088`)*
  3. `cd frontend` then `npm run dev` *(starts the website on port `5173`)*

---

## 2. Creating Your Account & Logging In

1. Open **`http://localhost:5173`**. You will land on the **Sign in** screen.
2. First time here? Click **Create one**.
3. Enter:
   - Your **Full name**
   - Your **Email address**
   - A **Password** *(at least 10 characters — e.g. a strong passphrase)*
4. Click **Create account**. You will be logged in automatically.

### What are the User Roles? (Who can do what?)

| Role | What it means in plain English |
| --- | --- |
| **DEVELOPER** *(default for new sign-ups)* | Can create and manage **their own** projects, upload code scans, check endpoints, view/fix findings, and export reports. |
| **READ_ONLY** | Can look at projects and reports assigned to them, **cannot** change or delete anything. |
| **SECURITY_ANALYST** | Can see **all** projects across the team, view the **Audit Log**, and view the **Staging Allowlist**. |
| **ADMIN** | Full control — everything above, **plus** adding/disabling internal staging sites on the **Staging Allowlist** and cleaning up old logs. |

*(Tip: To create an `ADMIN` account on a fresh setup, the administrator puts `CYBERGUARD_BOOTSTRAP_ADMIN_EMAIL` and `CYBERGUARD_BOOTSTRAP_ADMIN_PASSWORD` inside the `.env` file before starting the backend.)*

---

## 3. Your First 5-Minute Walkthrough (Step by Step)

Want to scan a project (for example, a Java/Maven project folder like `employer`) from start to finish? Just follow these **5 easy steps**:

1. **Create a Project** → Sidebar → **Projects & Assets** → **New Project** → give it a name (e.g., `EPFO Portal`), pick `STAGING`, click **Create Project**.
2. **Add an Asset (the thing you want to check)** → Click your new project → click **Register Asset** → choose `MODULE` or `REPOSITORY` → fill in name (e.g., `employer`), target path (e.g., `unified-portal/employer`), owner email, and allowed checks (`SAST`, `SECRETS`, `SCA`). Click **Save Asset**.
3. **Give Permission ("Authorise" it)** → CyberGuard refuses to scan anything without written permission recorded! Click **Authorise / Revoke** on the asset → choose `AUTHORISED` → enter a ticket/approval reference (e.g., `CAB-2026-01`) and the approver's name → click **Submit Decision**.
4. **Zip & Scan Your Code** → On your computer, zip your source folder (e.g., `employer.zip` — *no need to include `node_modules` or `target/`*). Go to Sidebar → **Scans (Source & Web)** → pick your asset → choose the `.zip` file → click **Start Source Scan**.
5. **Read Results & Download PDF Report** → You'll see live progress and a chart of issues. Click **Findings** to read and fix issues, or **Reports & Export** → **Export PDF / Export CSV** to share with your team or auditors!

---

## 4. Guide to Every Page (Feature by Feature)

### 🏠 1. Dashboard
Your home screen showing live numbers straight from the database (never fake numbers):
- **Projects:** How many projects you can see.
- **Authorised Assets:** How many targets have approved permission to be scanned.
- **Completed Scans:** How many source or website check-ups have finished.
- **Open Findings:** Issues still waiting to be fixed (`OPEN`, `IN_PROGRESS`, or `REOPENED`).
- **Platform Health:** Green **`UP`** badges mean the Backend API, PostgreSQL database, and Redis queue are all working properly.

---

### 📁 2. Projects & Assets
This is where you organize what you own — think of a **Project** as a folder, and **Assets** as the items inside it.

- **Creating a Project:** Click **New Project**, enter Name, Environment (`DEVELOPMENT`, `STAGING`, `PRODUCTION`, or `LAB`), optional repository link, and description.
- **Searching & Editing:** Use the search bar on **Projects & Assets**. Click any project card to rename, update, or delete it.
- **Adding Assets (Multi-Module Support):** Inside a project page:
  - You can add a **top-level repository** (e.g., `unified-portal`) and then add **child modules** inside it (e.g., `employer`, `member`, `pension`) by picking the parent in the **Parent Asset** dropdown!
  - Types you can register: `REPOSITORY`, `MODULE`, `WEBSITE`, `API`, `CONTAINER_IMAGE`, `CONFIG_BUNDLE`.
- **Authorise / Revoke Button:**
  - Every new asset starts as **`PENDING`**. No scan is allowed until it is **`AUTHORISED`**.
  - Click **Authorise / Revoke** to approve (with a ticket/email reference + approver name) or revoke permission anytime.
  - Click **History** to see every past approval or revocation.
- **Safety Check Button:**
  - Click **Safety Check** anytime to ask CyberGuard: *"Am I safely allowed to scan this right now?"*
  - It checks: (1) Is it authorised? (2) Is the test method allowed? (3) For websites/APIs, is the address safe (not pointing to private/internal cloud metadata servers unless an Admin allowlisted your staging site)?
  - You get an instant green **`ALLOWED`** or red **`BLOCKED`** box with plain-English reasons.

---

### 🔍 3. Scans (Source & Web)
This is where you **run** security check-ups.

#### At the top: Scanner Engine Status
Shows which tools are ready on this machine:
- **`CYBERGUARD_BUILTIN`** — Built-in code/config/secret checker (**always READY**).
- **`CYBERGUARD_PASSIVE_WEB`** — Built-in website header/cookie/TLS checker (**always READY**).
- **`GITLEAKS`**, **`TRIVY`**, **`SEMGREP`**, **`OWASP_ZAP_PASSIVE`** — Extra industry-standard Docker scanners. If any says **`UNAVAILABLE`**, it simply means its Docker image isn't downloaded yet — CyberGuard will honestly label that step **`SKIPPED`** (never makes up fake results).

#### Card A: Launch Source Archive Scan (for Code & Config)
1. Pick an **`AUTHORISED`** `REPOSITORY` or `MODULE` asset.
2. Upload a **`.zip`** file *(max 50 MB)*.
   - Built-in safety: CyberGuard automatically rejects dangerous "zip-slip" / zip-bomb archives and **never runs any code** inside your zip.
3. Choose checks:
   - **`SECRETS`** — catches hardcoded tokens (even commented-out ones!), plaintext passwords in `.properties`/`.env`, and embedded key files like `.pfx` / `.jks` / `.pem`.
   - **`SAST`** — flags risky code patterns (e.g., SQL strings glued with `+`, `Runtime.exec`, `eval()`, `innerHTML`).
   - **`SCA` / `SBOM`** — spots duplicate/old Java library families in `pom.xml` (e.g., `commons-lang` 2.x + 3.x) and copyleft license flags (e.g., iText 5 AGPL).
4. Click **Start Source Scan**.

#### Card B: Launch Passive Web / Staging Assessment (for Websites & APIs)
1. Pick an **`AUTHORISED`** `WEBSITE` or `API` asset.
2. Click **Start Passive Web Check**.
3. CyberGuard sends **gentle, read-only GET requests** (just like opening a page in a browser — never attacks or submits forms!) and checks:
   - Is it using **HTTPS**? Is the certificate valid and not expiring soon?
   - Are important browser protection headers present (`HSTS`, `CSP`, `X-Content-Type-Options`, `Referrer-Policy`, clickjacking protection)?
   - Are cookies protected with `HttpOnly`, `Secure`, and `SameSite`? *(Cookie values are always hidden!)*
   - Is CORS allowing everyone (`*`) with credentials?
   - Is the server accidentally advertising version numbers (`Server`, `X-Powered-By`)?
   - **Redirect Safety:** Every redirect hop is re-checked so a website can never trick CyberGuard into accessing an internal secret address.

#### Reading the Scan Detail Page
Click any scan in the table to see:
- Overall status (`QUEUED`, `RUNNING`, `COMPLETED`, `PARTIAL` = ran built-in scanner while optional Docker scanners were skipped, `FAILED`, `CANCELLED`)
- **Tool Executions** showing each tool's version, time, and finding count
- A **color-coded severity bar chart**
- Every finding from that scan (with **masked evidence**)
- A **Cancel** button while a scan is still running.

---

### 🗺️ 4. Endpoint Inventory
Think of this as a **map of every door (URL) into your application** — even if your old app has no API documentation!

You have **two ways** to fill it:
1. **Import OpenAPI 3.x (JSON / YAML):** Paste your Swagger/OpenAPI 3.x document into the box, pick an asset, click **Import Spec**.
2. **Discover Spring MVC Routes from ZIP:** Upload a `.zip` of a legacy Java Spring MVC project! CyberGuard reads `@RequestMapping`, `@GetMapping`, `@PostMapping`, `@RestController`, and `@ResponseBody`, **and cross-checks `shiro.xml` and `hdiv.xml`** automatically!

What the columns & badges mean:
- **`OPENAPI_3`** vs **`SPRING_MVC_SOURCE`** — came from official spec vs discovered directly from Java code.
- **`DECLARED`** — an authentication rule or security scheme was found.
- **`ANON_OR_PUBLIC`** — marked public/anonymous (e.g., `/no-auth/** = anon` or `security: []`). Double-check that it *should* be public!
- **`MISSING`** — no login rule declared in the spec/config checked.
- **`HDIV_EXEMPTION`** — a wildcard validation exemption (`parameters=".*"`) was spotted in `hdiv.xml`.
- **`BOLA_MANUAL_REVIEW`** — the URL contains an ID like `{id}` or `{uan}`. *This does NOT mean it is hacked* — it is simply a reminder for a human to verify User A can't access User B's record!

---

### ⚠️ 5. Findings (Reading & Fixing Issues)
Every issue CyberGuard discovers lands here.

- **Filter at the top** by **Severity** or **Status**:
  - **`CRITICAL`** — Fix immediately (e.g., exposed token/credential).
  - **`HIGH`** — Fix very soon (e.g., plaintext secret property, embedded `.pfx`/key file, no HTTPS, wildcard CORS with credentials).
  - **`MEDIUM`** — Important hardening (e.g., potential SQL concatenation, missing CSP/HSTS, weak `web.xml`/`hdiv.xml` setting, duplicate legacy JARs).
  - **`LOW` / `INFORMATIONAL`** — Best-practice cleanup or observation (e.g., AGPL license review, missing rate-limit header — *note: missing header does NOT prove rate limiting is absent*).
- **Click any finding title** to expand and read:
  - Plain explanation & exact **file name + line number**
  - **Confidence** (`HIGH`, `MEDIUM`, `LOW`) — CyberGuard tells you honestly when something is *confirmed* vs a *potential lead* to double-check
  - **Evidence (redacted)** — secrets and cookies always show `[REDACTED]`
  - **Impact** (what could go wrong) & **Remediation** (how to fix it)
  - **Assign Task** box (pick Assignee email, Priority `P1_CRITICAL`–`P4_LOW`, Due Date)
  - **Notes & Comments** box to collaborate with your team
- **Change Status** using the dropdown on the right:
  - `OPEN` → `IN_PROGRESS` → `FIXED` *(or `ACCEPTED_RISK` / `FALSE_POSITIVE` / `REOPENED`)*
- *(Tip: If you fix an issue and re-scan the same asset, CyberGuard won't create duplicate rows — it smartly updates `Last seen`!)*

---

### ✅ 6. Remediation Board
A simple **4-column to-do board** organized by urgency:
- **`P1_CRITICAL`** → **`P2_HIGH`** → **`P3_MEDIUM`** → **`P4_LOW`**

Any finding you assign inside the **Findings** page automatically shows up here with its owner, current status, and due date — great for daily stand-ups and sprint planning!

---

### 📄 7. Reports & Export
Create clean, shareable reports for management, QA, or auditors (STQC / internal VAPT reviews).

1. Select any completed or partial scan from the dropdown.
2. You will immediately see:
   - **Severity Totals** (`Total`, `Critical`, `High`, `Medium`, `Low`, `Info`)
   - **Rescan Comparison** *(when you've scanned the same asset before)*: shows how many issues are **New**, **Persisting**, or **Resolved**!
   - **Limitations & Scope** (honest disclaimers — e.g., if an external tool was skipped)
   - **Compliance Mapping Tags** (e.g., `CWE-798`, `OWASP A02:2021`, `Audit: Secrets Hygiene`) — *helpful review aids, not formal certification*.
3. Click:
   - **Export PDF** — downloads a nicely formatted, multi-page PDF report.
   - **Export CSV** — downloads an Excel-safe spreadsheet *(protected against formula injection attacks)*.

---

### 🛡️ 8. Staging Allowlist *(Admin & Security Analyst only)*
For safety, CyberGuard **blocks** scanning internal/private addresses like `127.0.0.1`, `10.x.x.x`, or `192.168.x.x` by default.
- If your team needs to run a **Passive Web Check** against an **internal staging website**, an **`ADMIN`** opens **Staging Allowlist**, enters the exact hostname (e.g., `staging.epfo.internal`) or narrow IP range (e.g., `10.20.30.0/24`), adds an **authorisation ticket reference**, **justification**, and an **expiry date** (max 365 days).
- You can **Disable** or **Delete** any entry in one click.
- **Extra safety rule:** Cloud metadata addresses (like `169.254.169.254`) are **permanently blocked** — even an Admin cannot allowlist them.

---

### 📜 9. Audit Log *(Admin & Security Analyst only)*
A tamper-resistant diary of every important action:
- Who registered, logged in, failed login, or logged out
- Who created/changed/deleted projects and assets
- Who approved or revoked scan permissions
- Who launched/cancelled scans or exported PDF/CSV reports
- Who changed finding statuses or purged old logs
*(Passwords, cookies, and tokens are **never** recorded here.)*

---

## 5. Common Questions & Troubleshooting (FAQ)

**Q: Why does a scan say "BLOCKED by safety gate"?**  
A: Check three things on your asset page: (1) Status must be **`AUTHORISED`** (not `PENDING`/`REVOKED`), (2) the scan method (`SAST`, `SECRETS`, `PASSIVE_WEB`) must be selected in the asset's allowed methods, and (3) for internal website URLs, an Admin must add it to **Staging Allowlist**.

**Q: Why does my scan say `PARTIAL` instead of `COMPLETED`?**  
A: That's completely normal if optional Docker scanner images (`Gitleaks`, `Trivy`, `Semgrep`, `OWASP ZAP`) aren't downloaded yet. The built-in CyberGuard scanner **did finish** and found real issues; the missing external tools were honestly marked **`SKIPPED`**.

**Q: Does CyberGuard invent CVSS scores?**  
A: **No.** We never make up numbers. Every finding clearly shows its **Severity** (`CRITICAL`–`INFORMATIONAL`) and **Confidence** (`HIGH`, `MEDIUM`, `LOW`).

**Q: My PDF report or website didn't load — what should I check?**  
A: Open **Dashboard** and look at **Platform Health**. All three (`Backend API`, `PostgreSQL`, `Redis Queue Store`) should say green **`UP`**. If not, run `docker compose up -d` and make sure the backend is running on port `8088`.

**Q: I see a critical secret finding — what should I do first?**  
A: **Rotate/change the secret first** in the real system (Git/SonarQube/DB/cloud), remove it from your source code, mark the finding **`IN_PROGRESS`**, and then **re-scan** to verify it's gone before marking **`FIXED`**.

---

## 6. Quick Safety Checklist for Teams

- ✅ Only scan websites, APIs, and code you **own or have written permission** to test.
- ✅ Always keep your **`.env`** file and real certificates **out of Git**.
- ✅ Turn on **`HTTPS`** and **`CYBERGUARD_COOKIE_SECURE=true`** before sharing CyberGuard with a real team.
- ✅ Run `POST /api/v1/admin/retention/purge` (Admin only) periodically to clean up audit logs older than 180 days (minimum 30 days kept for security history).
