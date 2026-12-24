package com.cyberguard.finding;

import java.util.List;

/**
 * Industry-standard finding explanation, remediation playbook, Before/After code patterns,
 * verification checklist, SLA target, and authoritative references modeled after SonarQube,
 * Snyk, OWASP Dependency-Track, and DefectDojo best practices.
 *
 * Standards tags are review aids only and do NOT represent formal certification.
 */
public final class FindingGuidanceCatalog {

    public record ReferenceLink(String label, String url) {}

    public record FindingGuidance(
            String whyItMatters,
            String codeLanguage,
            String vulnerableExample,
            String secureExample,
            List<String> verificationSteps,
            List<String> standards,
            int slaDays,
            List<ReferenceLink> references
    ) {}

    private FindingGuidanceCatalog() {
    }

    public static int slaDaysFor(FindingSeverity severity) {
        if (severity == null) return 90;
        return switch (severity) {
            case CRITICAL -> 7;
            case HIGH -> 30;
            case MEDIUM -> 90;
            case LOW -> 180;
            case INFORMATIONAL -> 0;
        };
    }

    public static FindingGuidance resolve(Finding f) {
        String rule = f.getRuleId() == null ? "" : f.getRuleId().toUpperCase();
        String cat = f.getCategory() == null ? "" : f.getCategory().toUpperCase();
        int sla = slaDaysFor(f.getSeverity());

        if (rule.contains("SECRET-TOKEN") || rule.contains("SECRET-PROPERTY")) {
            return new FindingGuidance(
                    "Hardcoded tokens or credential properties committed to source control can be leaked through Git history, backups, developer laptops, CI logs, or read-only repository access — enabling immediate unauthorized access even after deleting the file from the latest commit.",
                    "properties / env",
                    "# Noncompliant (committed in repo)\nsonar.token=sqp_example_redacted_token\ndb.password=HardcodedSecret123!",
                    "# Compliant (externalized via env / vault)\nsonar.token=${SONAR_TOKEN}\ndb.password=${DB_PASSWORD}",
                    List.of(
                            "Rotate/revoke the exposed token or password immediately in the issuing system.",
                            "Remove the literal value from source files and purge from Git history (e.g., git filter-repo) if committed.",
                            "Verify the application starts cleanly using environment variables or a secret manager, then re-scan."
                    ),
                    List.of("CWE-798", "OWASP A02:2021", "OWASP ASVS V2.10", "CWE Top 25"),
                    sla,
                    List.of(
                            new ReferenceLink("CWE-798: Hard-coded Credentials", "https://cwe.mitre.org/data/definitions/798.html"),
                            new ReferenceLink("OWASP Secrets Management Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html")
                    )
            );
        }

        if (rule.contains("KEYSTORE")) {
            return new FindingGuidance(
                    "Embedded PKCS#12 (.pfx) or JKS keystores inside source repositories bundle private keys alongside code. Anyone with repository read access can extract the archive and potentially decrypt TLS traffic, forge signatures, or impersonate the service.",
                    "bash / deployment",
                    "# Noncompliant\nsrc/main/resources/EPFO.pfx   # committed inside WAR/Git",
                    "# Compliant\n# Mount read-only at runtime from vault/HSM:\nKEYSTORE_PATH=/etc/secrets/service.pfx\nKEYSTORE_PASSWORD=${KEYSTORE_PASS}",
                    List.of(
                            "Move the certificate/keystore to a managed secrets store or HSM outside Git.",
                            "Reissue/rotate the certificate if the repository was shared widely.",
                            "Add *.pfx, *.p12, *.jks, *.pem to .gitignore and verify CI builds inject it at deploy time."
                    ),
                    List.of("CWE-321", "CWE-798", "OWASP A02:2021", "OWASP ASVS V6.4"),
                    sla,
                    List.of(
                            new ReferenceLink("CWE-321: Hard-coded Cryptographic Key", "https://cwe.mitre.org/data/definitions/321.html"),
                            new ReferenceLink("OWASP Key Management Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html")
                    )
            );
        }

        if (rule.contains("SQL")) {
            return new FindingGuidance(
                    "Building SQL queries by concatenating strings with user-controlled values lets attackers alter query logic (CWE-89). In enterprise portals this can lead to unauthorized data dumps, privilege bypass, tampering, or database takeover.",
                    "java",
                    "// Noncompliant (string concatenation)\nString sql = \"SELECT * FROM employers WHERE code = '\" + empCode + \"'\";\njdbcTemplate.query(sql, rowMapper);",
                    "// Compliant (parameterized bind variable)\nString sql = \"SELECT * FROM employers WHERE code = ?\";\njdbcTemplate.query(sql, rowMapper, empCode);",
                    List.of(
                            "Replace string concatenation with PreparedStatement placeholders (?) or NamedParameterJdbcTemplate (:param).",
                            "Validate dynamic ORDER BY / column identifiers against a strict server-side allowlist.",
                            "Add a regression test passing quotes/operators (e.g., \"' OR '1'='1\") and confirm literal matching."
                    ),
                    List.of("CWE-89", "OWASP A03:2021", "OWASP ASVS V5.3.4", "CWE Top 25"),
                    sla,
                    List.of(
                            new ReferenceLink("CWE-89: SQL Injection", "https://cwe.mitre.org/data/definitions/89.html"),
                            new ReferenceLink("OWASP Query Parameterization Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html")
                    )
            );
        }

        if (rule.contains("DOM") || rule.contains("XSS")) {
            return new FindingGuidance(
                    "Assigning untrusted data to unsafe browser sinks like innerHTML, document.write, or eval() lets attackers execute arbitrary JavaScript in victims' browsers — risking session hijacking, CSRF bypass, and malicious actions inside authenticated portals.",
                    "javascript",
                    "// Noncompliant (interprets HTML/script)\nelement.innerHTML = \"<b>\" + response.userMessage + \"</b>\";",
                    "// Compliant (renders plain text safely)\nelement.textContent = response.userMessage;",
                    List.of(
                            "Prefer textContent / innerText / createElement instead of innerHTML or document.write().",
                            "If rich HTML is strictly required, sanitize first with DOMPurify using an explicit allowlist.",
                            "Pair with a restrictive Content-Security-Policy (CSP) header and test with harmless markers like <b>test</b>."
                    ),
                    List.of("CWE-79", "OWASP A03:2021", "OWASP ASVS V5.3.3", "CWE Top 25"),
                    sla,
                    List.of(
                            new ReferenceLink("CWE-79: Cross-site Scripting", "https://cwe.mitre.org/data/definitions/79.html"),
                            new ReferenceLink("OWASP DOM-based XSS Prevention Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html")
                    )
            );
        }

        if (rule.contains("HDIV")) {
            return new FindingGuidance(
                    "Broad HDIV parameter/integrity exemptions disable tamper protection on those routes. Attackers can modify hidden IDs, workflow states, or action parameters directly in HTTP requests to bypass UI constraints.",
                    "xml",
                    "<!-- Noncompliant (wildcard bypass) -->\n<hdiv:validation id=\"ex\" url=\"/remove/.*\" parameters=\".*\"/>",
                    "<!-- Compliant (narrow explicit allowlist) -->\n<hdiv:validation id=\"ex\" url=\"/remove/showDetails\" parameters=\"pageNo\">\n  <hdiv:acceptedPattern>^[0-9]{1,5}$</hdiv:acceptedPattern>\n</hdiv:validation>",
                    List.of(
                            "Confirm each exempted URL truly requires dynamic non-HDIV parameters.",
                            "Narrow URL and parameter wildcards (.*) to explicit field names with strict regex patterns.",
                            "Enforce server-side ownership/authorization checks inside the controller independent of HDIV."
                    ),
                    List.of("CWE-20", "CWE-639", "OWASP A01:2021", "OWASP ASVS V4.1"),
                    sla,
                    List.of(
                            new ReferenceLink("CWE-20: Improper Input Validation", "https://cwe.mitre.org/data/definitions/20.html"),
                            new ReferenceLink("OWASP Input Validation Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html")
                    )
            );
        }

        if (rule.contains("COOKIE")) {
            return new FindingGuidance(
                    "When session cookies lack the Secure flag, browsers may transmit them over plain HTTP connections (e.g., accidental downgrade or mixed link), allowing network attackers to steal active authenticated sessions.",
                    "xml",
                    "<!-- Noncompliant -->\n<cookie-config>\n  <http-only>true</http-only>\n  <!-- <secure>true</secure> -->\n</cookie-config>",
                    "<!-- Compliant (HTTPS production) -->\n<cookie-config>\n  <http-only>true</http-only>\n  <secure>true</secure>\n</cookie-config>",
                    List.of(
                            "Enable <secure>true</secure> and <http-only>true</http-only> on session cookies in HTTPS environments.",
                            "Set SameSite=Lax or Strict via reverse proxy / servlet filter where compatible.",
                            "Confirm Set-Cookie response headers on staging with a passive web check."
                    ),
                    List.of("CWE-614", "CWE-1004", "OWASP A05:2021", "OWASP ASVS V3.4"),
                    sla,
                    List.of(
                            new ReferenceLink("CWE-614: Sensitive Cookie Without Secure", "https://cwe.mitre.org/data/definitions/614.html"),
                            new ReferenceLink("OWASP Session Management Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html")
                    )
            );
        }

        if (rule.contains("DEV-PROFILE")) {
            return new FindingGuidance(
                    "Development or debug profiles left active in deployment descriptors can expose verbose stack traces, relax security checks, or enable test endpoints in staging/production.",
                    "xml",
                    "<!-- Noncompliant in prod/staging -->\n<param-name>spring.profiles.active</param-name>\n<param-value>dev</param-value>",
                    "<!-- Compliant (controlled per environment) -->\n<!-- Set -Dspring.profiles.active=prod via server config -->",
                    List.of(
                            "Remove hardcoded dev profile defaults from web.xml.",
                            "Inject environment profiles strictly via deployment configuration.",
                            "Verify startup logs confirm production/staging profile is active."
                    ),
                    List.of("CWE-489", "OWASP A05:2021", "OWASP ASVS V14.2"),
                    sla,
                    List.of(
                            new ReferenceLink("CWE-489: Active Debug Code", "https://cwe.mitre.org/data/definitions/489.html")
                    )
            );
        }

        if (rule.contains("RISKY-API")) {
            return new FindingGuidance(
                    "APIs such as Runtime.exec, ProcessBuilder, ObjectInputStream.readObject, or dynamic reflection allow OS command injection or unsafe deserialization if attacker-controlled input reaches them.",
                    "java",
                    "// Noncompliant\nRuntime.getRuntime().exec(\"cmd /c \" + userFile);\n// or unfiltered: new ObjectInputStream(in).readObject();",
                    "// Compliant (fixed command args / allowlist / avoid Java serialization)\nProcessBuilder pb = new ProcessBuilder(\"/usr/bin/pdftotext\", validatedPath);\n// Prefer JSON (Jackson) with strict DTO typing instead of readObject().",
                    List.of(
                            "Trace whether any user-supplied input can reach the flagged API call.",
                            "Replace shell invocation with native Java libraries or strict argument arrays (no shell wrapper).",
                            "Replace Java native deserialization with JSON/DTO parsing or enforce ObjectInputFilter allowlists."
                    ),
                    List.of("CWE-78", "CWE-502", "OWASP A03:2021", "OWASP A08:2021"),
                    sla,
                    List.of(
                            new ReferenceLink("CWE-78: OS Command Injection", "https://cwe.mitre.org/data/definitions/78.html"),
                            new ReferenceLink("OWASP Deserialization Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html")
                    )
            );
        }

        if (cat.equals("SCA_DEPENDENCY") || rule.contains("LEGACY-DUPLICATE")) {
            return new FindingGuidance(
                    "Maintaining duplicate or End-of-Life (EOL) library versions (e.g., commons-httpclient 3.x alongside httpclient 4.x/5.x) leaves unpatched security flaws on the classpath and creates unpredictable dependency resolution conflicts.",
                    "xml (pom.xml)",
                    "<!-- Noncompliant: EOL + duplicate major family -->\n<dependency>\n  <groupId>commons-httpclient</groupId>\n  <artifactId>commons-httpclient</artifactId>\n  <version>3.1</version>\n</dependency>",
                    "<!-- Compliant: single supported version -->\n<dependency>\n  <groupId>org.apache.httpcomponents.client5</groupId>\n  <artifactId>httpclient5</artifactId>\n  <version>${httpclient5.version}</version>\n</dependency>",
                    List.of(
                            "Check `mvn dependency:tree` to see which direct or transitive module pulls the EOL library.",
                            "Migrate callers to the maintained major release and exclude the legacy artifact.",
                            "Re-run Trivy/SCA scan to confirm no duplicate EOL family remains on the classpath."
                    ),
                    List.of("CWE-1104", "OWASP A06:2021", "OWASP ASVS V14.2"),
                    sla,
                    List.of(
                            new ReferenceLink("CWE-1104: Unmaintained Third Party Components", "https://cwe.mitre.org/data/definitions/1104.html"),
                            new ReferenceLink("OWASP Vulnerable Component Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html")
                    )
            );
        }

        if (cat.equals("LICENSE_RISK")) {
            return new FindingGuidance(
                    "Strong copyleft licenses (such as AGPL) may obligate legal review or source disclosure if software is distributed or operated as a network service without a commercial license.",
                    "xml (pom.xml)",
                    "<!-- Review license terms -->\n<groupId>com.itextpdf</groupId>\n<artifactId>itextpdf</artifactId> <!-- AGPL -->",
                    "<!-- Alternative permissive option (verify feature parity) -->\n<!-- OpenPDF (LGPL/MPL) or Apache PDFBox (Apache 2.0) -->",
                    List.of(
                            "Confirm with legal/procurement whether a commercial license is already held.",
                            "If not, evaluate migration to Apache PDFBox or OpenPDF and run full document regression tests."
                    ),
                    List.of("License Compliance", "SBOM Governance"),
                    sla,
                    List.of(
                            new ReferenceLink("Apache PDFBox (Apache 2.0)", "https://pdfbox.apache.org/")
                    )
            );
        }

        if (cat.equals("TRANSPORT_TLS") || cat.equals("WEB_HEADERS") || cat.equals("WEB_CORS")) {
            return new FindingGuidance(
                    "Missing browser security headers (CSP, HSTS, X-Content-Type-Options, frame protections), weak TLS, or permissive CORS policies weaken defense-in-depth and expose users to clickjacking, downgrade, and cross-origin data theft.",
                    "nginx / headers",
                    "# Noncompliant\nAccess-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true",
                    "# Compliant\nStrict-Transport-Security: max-age=31536000; includeSubDomains\nX-Content-Type-Options: nosniff\nX-Frame-Options: DENY\nContent-Security-Policy: default-src 'self'; frame-ancestors 'none'",
                    List.of(
                            "Apply recommended headers at the reverse proxy or Spring Security filter layer.",
                            "Restrict CORS Allowed-Origins to explicit trusted origins when credentials are enabled.",
                            "Re-run a passive web assessment against staging to confirm headers appear on every response."
                    ),
                    List.of("CWE-16", "CWE-942", "OWASP A05:2021", "OWASP ASVS V14.4"),
                    sla,
                    List.of(
                            new ReferenceLink("OWASP Secure Headers Project", "https://owasp.org/www-project-secure-headers/")
                    )
            );
        }

        return new FindingGuidance(
                f.getImpact() != null ? f.getImpact() : "This finding represents a defensive security weakness or observation that warrants engineering review.",
                "text",
                "Review the flagged location and redacted evidence above.",
                f.getRemediation() != null ? f.getRemediation() : "Apply least-privilege, input validation, and secure configuration defaults.",
                List.of(
                        "Inspect the flagged file/endpoint and confirm whether attacker-controlled input applies.",
                        "Apply the remediation guidance and verify with unit/integration tests.",
                        "Re-scan the asset to confirm the finding is resolved."
                ),
                List.of("OWASP Review", cat),
                sla,
                List.of(
                        new ReferenceLink("OWASP Top 10:2021", "https://owasp.org/Top10/"),
                        new ReferenceLink("CISA Known Exploited Vulnerabilities", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
                )
        );
    }
}
