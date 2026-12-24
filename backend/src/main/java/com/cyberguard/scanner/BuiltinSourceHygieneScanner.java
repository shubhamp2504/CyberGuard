package com.cyberguard.scanner;

import com.cyberguard.finding.FindingConfidence;
import com.cyberguard.finding.FindingSeverity;
import com.cyberguard.scan.ExecutionStatus;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

@Component
public class BuiltinSourceHygieneScanner implements SourceScannerAdapter {

    private static final String TOOL_NAME = "CYBERGUARD_BUILTIN";
    private static final String VERSION = "1.1.0";
    private static final long MAX_FILE_BYTES = 1_500_000L;
    private static final int DEFAULT_MAX_FINDINGS_PER_RULE = 500;

    private final int maxFindingsPerRule;

    public BuiltinSourceHygieneScanner() {
        this(DEFAULT_MAX_FINDINGS_PER_RULE);
    }

    @Autowired
    public BuiltinSourceHygieneScanner(
            @Value("${cyberguard.scanner.max-findings-per-rule:500}") int maxFindingsPerRule
    ) {
        this.maxFindingsPerRule = Math.max(10, Math.min(maxFindingsPerRule, 5_000));
    }

    private static final Set<String> KEYSTORE_EXTS = Set.of(".pfx", ".p12", ".jks", ".keystore", ".key", ".pem");
    private static final Set<String> TEXT_EXTS = Set.of(
            ".java", ".jsp", ".jspf", ".js", ".ts", ".tsx", ".jsx",
            ".xml", ".properties", ".yml", ".yaml", ".env", ".json", ".conf"
    );
    private static final Set<String> SKIP_DIRS = Set.of("node_modules", ".git", "target", "dist", "build", "bower_components");

    private static final Pattern TOKEN_PATTERN = Pattern.compile(
            "(sqp_[A-Za-z0-9]{16,}|squ_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"
    );
    private static final Pattern PROP_SECRET_PATTERN = Pattern.compile(
            "(?i)^\\s*([a-z0-9._-]*(?:password|secret|token|api[-_.]?key)[a-z0-9._-]*)\\s*=\\s*([^\\s$#{][^\\s]{5,})"
    );
    private static final Pattern SQL_CONCAT_PATTERN = Pattern.compile(
            "(?i)(SELECT|INSERT|UPDATE|DELETE)\\b.{0,120}\"\\s*\\+"
    );
    private static final Pattern EXEC_PATTERN = Pattern.compile(
            "(Runtime\\.getRuntime\\(\\)\\.exec\\(|new\\s+ProcessBuilder\\(|new\\s+ObjectInputStream\\(|new\\s+XMLDecoder\\()"
    );
    private static final Pattern DOM_SINK_PATTERN = Pattern.compile(
            "(\\beval\\s*\\(|document\\.write\\s*\\(|\\.innerHTML\\s*=)"
    );

    @Override
    public String toolName() {
        return TOOL_NAME;
    }

    @Override
    public String description() {
        return "Built-in read-only secret, keystore, config (web.xml/hdiv.xml/pom.xml), and static hygiene scanner";
    }

    @Override
    public Set<String> supportedMethods() {
        return Set.of("SAST", "SECRETS", "SCA", "SBOM");
    }

    @Override
    public ScannerStatusResponse checkAvailability() {
        return new ScannerStatusResponse(
                TOOL_NAME,
                description(),
                supportedMethods().stream().sorted().toList(),
                true,
                VERSION,
                "Built-in engine available (no external binary required)."
        );
    }

    @Override
    public ScannerExecutionResult scan(Path workspace, BooleanSupplier isCancelled) {
        long start = System.currentTimeMillis();
        List<NormalizedFinding> findings = new ArrayList<>();
        int sqlCount = 0;
        int domCount = 0;
        int execCount = 0;
        int ignoredByFile = 0;
        int skippedI18nProps = 0;
        boolean sqlCapped = false;
        boolean domCapped = false;
        boolean execCapped = false;

        List<String> ignorePatterns = loadCyberGuardIgnore(workspace);

        try (Stream<Path> walk = Files.walk(workspace)) {
            List<Path> allFiles = walk
                    .filter(Files::isRegularFile)
                    .filter(p -> !isInSkippedDir(workspace, p))
                    .toList();

            List<Path> files = new ArrayList<>(allFiles.size());
            for (Path p : allFiles) {
                String rel = workspace.relativize(p).toString().replace('\\', '/');
                if (matchesIgnore(rel, ignorePatterns)) {
                    ignoredByFile++;
                } else {
                    files.add(p);
                }
            }

            for (Path file : files) {
                if (isCancelled.getAsBoolean()) {
                    return new ScannerExecutionResult(TOOL_NAME, VERSION, ExecutionStatus.CANCELLED,
                            "Scan cancelled by user.", System.currentTimeMillis() - start, findings);
                }

                String relPath = workspace.relativize(file).toString().replace('\\', '/');
                String lowerName = file.getFileName().toString().toLowerCase(Locale.ROOT);

                if (endsWithAny(lowerName, KEYSTORE_EXTS)) {
                    findings.add(new NormalizedFinding(
                            TOOL_NAME,
                            "CG-KEYSTORE-EMBEDDED",
                            "Embedded keystore or key material artifact: " + file.getFileName(),
                            "Binary/key artifact found inside source tree. Private keys and certificates with private keys must not be committed to source control.",
                            "SECRETS",
                            FindingSeverity.HIGH,
                            FindingConfidence.HIGH,
                            relPath,
                            null,
                            "File detected by extension only (contents intentionally not read).",
                            "Compromised private keys allow impersonation, TLS interception, or forged digital signatures.",
                            "Move keystores to a secrets manager / HSM / runtime mount outside source control and rotate if previously committed.",
                            "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"
                    ));
                    continue;
                }

                if (!endsWithAny(lowerName, TEXT_EXTS)) {
                    continue;
                }
                if (Files.size(file) > MAX_FILE_BYTES) {
                    continue;
                }

                List<String> lines = readLinesSafely(file);
                if (lowerName.equals("web.xml")) {
                    inspectWebXml(relPath, lines, findings);
                } else if (lowerName.equals("hdiv.xml")) {
                    inspectHdivXml(relPath, lines, findings);
                } else if (lowerName.equals("pom.xml")) {
                    inspectPomXml(relPath, lines, findings);
                }

                for (int i = 0; i < lines.size(); i++) {
                    String line = lines.get(i);
                    int lineNum = i + 1;

                    // High-confidence token patterns (including commented-out tokens!)
                    Matcher tokenMatcher = TOKEN_PATTERN.matcher(line);
                    if (tokenMatcher.find()) {
                        findings.add(new NormalizedFinding(
                                TOOL_NAME,
                                "CG-SECRET-TOKEN",
                                "Potential hardcoded API/access token",
                                "A token-like credential pattern was detected in source or config (including commented lines).",
                                "SECRETS",
                                FindingSeverity.CRITICAL,
                                FindingConfidence.HIGH,
                                relPath,
                                lineNum,
                                "Redacted token: " + SecretRedactor.maskToken(tokenMatcher.group(1)),
                                "Exposed tokens may grant unauthorised access to CI/CD, SonarQube, cloud, or source-control services.",
                                "Revoke and rotate this token immediately, purge it from Git history, and inject via secret manager.",
                                "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"
                        ));
                    }

                    // Property file plaintext secrets (skip i18n UI label bundles; token check above still runs!)
                    if (lowerName.endsWith(".properties") || lowerName.endsWith(".env")) {
                        if (isI18nBundle(relPath, lowerName)) {
                            if (i == 0) skippedI18nProps++;
                        } else {
                            Matcher propMatcher = PROP_SECRET_PATTERN.matcher(line);
                            if (propMatcher.find() && !line.trim().startsWith("#")) {
                                String key = propMatcher.group(1);
                                findings.add(new NormalizedFinding(
                                        TOOL_NAME,
                                        "CG-SECRET-PROPERTY",
                                        "Hardcoded credential property: " + key,
                                        "Plaintext password/secret/token property detected in configuration file.",
                                        "SECRETS",
                                        FindingSeverity.HIGH,
                                        FindingConfidence.MEDIUM,
                                        relPath,
                                        lineNum,
                                        key + "=[REDACTED]",
                                        "Hardcoded config credentials expose databases, caches, or external APIs to anyone with repo or artifact access.",
                                        "Externalize secrets to environment variables, vault, or server JNDI/secret store.",
                                        "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"
                                ));
                            }
                        }
                    }

                    if (lowerName.endsWith(".java")) {
                        if (SQL_CONCAT_PATTERN.matcher(line).find()) {
                            if (sqlCount < maxFindingsPerRule) {
                                sqlCount++;
                                findings.add(new NormalizedFinding(
                                        TOOL_NAME,
                                        "CG-JAVA-SQL-CONCAT",
                                        "Potential SQL string concatenation",
                                        "SQL keyword appears concatenated with '+' in Java code. Verify whether user input can reach this query.",
                                        "SAST",
                                        FindingSeverity.MEDIUM,
                                        FindingConfidence.LOW,
                                        relPath,
                                        lineNum,
                                        SecretRedactor.redactText(line.trim()),
                                        "If untrusted input is concatenated into SQL, attackers may manipulate database queries (SQL injection).",
                                        "Use parameterized queries (PreparedStatement / NamedParameterJdbcTemplate / JPA bind parameters).",
                                        "https://owasp.org/Top10/A03_2021-Injection/"
                                ));
                            } else {
                                sqlCapped = true;
                            }
                        }
                        if (EXEC_PATTERN.matcher(line).find()) {
                            if (execCount < maxFindingsPerRule) {
                                execCount++;
                                findings.add(new NormalizedFinding(
                                        TOOL_NAME,
                                        "CG-JAVA-RISKY-API",
                                        "Risky command execution or deserialization API usage",
                                        "Detected Runtime.exec, ProcessBuilder, ObjectInputStream, or XMLDecoder usage.",
                                        "SAST",
                                        FindingSeverity.MEDIUM,
                                        FindingConfidence.LOW,
                                        relPath,
                                        lineNum,
                                        SecretRedactor.redactText(line.trim()),
                                        "Unsafe command execution or Java deserialization can lead to remote code execution if untrusted input is passed.",
                                        "Avoid executing OS commands or native deserialization on untrusted data; validate/allowlist strictly or use safe parsers.",
                                        "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/"
                                ));
                            } else {
                                execCapped = true;
                            }
                        }
                    }

                    if ((lowerName.endsWith(".js") || lowerName.endsWith(".jsp"))
                            && DOM_SINK_PATTERN.matcher(line).find()) {
                        if (domCount < maxFindingsPerRule) {
                            domCount++;
                            findings.add(new NormalizedFinding(
                                    TOOL_NAME,
                                    "CG-JS-DOM-SINK",
                                    "Potential unsafe DOM sink / eval usage",
                                    "Detected eval(), document.write(), or innerHTML assignment. Review for XSS if untrusted data flows into it.",
                                    "SAST",
                                    FindingSeverity.MEDIUM,
                                    FindingConfidence.LOW,
                                    relPath,
                                    lineNum,
                                    SecretRedactor.redactText(line.trim()),
                                    "Improperly encoded dynamic content written to DOM sinks may enable cross-site scripting (XSS).",
                                    "Prefer textContent / safe DOM APIs and properly escape untrusted values on both server and client.",
                                    "https://owasp.org/Top10/A03_2021-Injection/"
                            ));
                        } else {
                            domCapped = true;
                        }
                    }
                }
            }

            StringBuilder summary = new StringBuilder();
            summary.append("Scanned ").append(files.size()).append(" files; found ").append(findings.size())
                    .append(" potential/confirmed hygiene items (rule cap=").append(maxFindingsPerRule).append(").");
            if (skippedI18nProps > 0) {
                summary.append(" Skipped property-label checks on ").append(skippedI18nProps).append(" i18n bundle(s).");
            }
            if (ignoredByFile > 0) {
                summary.append(" Excluded ").append(ignoredByFile).append(" file(s) via .cyberguardignore.");
            }
            if (sqlCapped || domCapped || execCapped) {
                summary.append(" Some noisy rules reached cap.");
            }

            return new ScannerExecutionResult(
                    TOOL_NAME, VERSION, ExecutionStatus.COMPLETED,
                    summary.toString(),
                    System.currentTimeMillis() - start, findings
            );
        } catch (IOException ex) {
            return new ScannerExecutionResult(
                    TOOL_NAME, VERSION, ExecutionStatus.FAILED,
                    "Built-in scan failed: " + ex.getMessage(),
                    System.currentTimeMillis() - start, findings
            );
        }
    }

    private void inspectWebXml(String relPath, List<String> lines, List<NormalizedFinding> findings) {
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.contains("<param-value>dev</param-value>") && !line.trim().startsWith("<!--")) {
                findings.add(new NormalizedFinding(
                        TOOL_NAME, "CG-WEBXML-DEV-PROFILE",
                        "Spring 'dev' profile active in web.xml",
                        "web.xml sets spring.profiles.active to 'dev'. Ensure production builds override this cleanly.",
                        "CONFIG_MISCONFIG", FindingSeverity.MEDIUM, FindingConfidence.HIGH,
                        relPath, i + 1, line.trim(),
                        "Running a dev profile in staging or production may relax security settings, enable verbose logs, or use dev endpoints.",
                        "Externalize active Spring profile via server/container configuration instead of hardcoding 'dev' in web.xml.",
                        "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"
                ));
            }
            if (line.contains("<secure>true</secure>") && line.contains("<!--")) {
                findings.add(new NormalizedFinding(
                        TOOL_NAME, "CG-WEBXML-COOKIE-SECURE-DISABLED",
                        "Session cookie <secure>true</secure> is commented out in web.xml",
                        "Session cookies may be transmitted over unencrypted HTTP if TLS-only enforcement is not applied at the proxy/container.",
                        "CONFIG_MISCONFIG", FindingSeverity.HIGH, FindingConfidence.HIGH,
                        relPath, i + 1, line.trim(),
                        "Session hijacking risk if a user accesses the application over plaintext HTTP.",
                        "Enable <secure>true</secure> in production deployments and enforce HTTPS + HSTS.",
                        "https://owasp.org/www-community/controls/SecureCookieAttribute"
                ));
            }
        }
    }

    private void inspectHdivXml(String relPath, List<String> lines, List<NormalizedFinding> findings) {
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.contains("confidentiality=\"false\"") || line.contains("avoidCookiesIntegrity=\"true\"")) {
                findings.add(new NormalizedFinding(
                        TOOL_NAME, "CG-HDIV-WEAK-CONFIG",
                        "Weakened HDIV protection flag detected",
                        "HDIV configuration disables confidentiality or cookie integrity checks.",
                        "CONFIG_MISCONFIG", FindingSeverity.MEDIUM, FindingConfidence.HIGH,
                        relPath, i + 1, line.trim(),
                        "Reduces HDIV's defense against parameter/cookie tampering.",
                        "Re-enable confidentiality and cookie integrity where compatible with application workflows.",
                        "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"
                ));
            }
            if (line.contains("paramsWithoutValidation") || line.contains("parameters=\".*\"")) {
                findings.add(new NormalizedFinding(
                        TOOL_NAME, "CG-HDIV-VALIDATION-BYPASS",
                        "Wildcard HDIV parameter validation exemption",
                        "Broad parameters=\".*\" exemption bypasses HDIV validation on matched URLs.",
                        "CONFIG_MISCONFIG", FindingSeverity.MEDIUM, FindingConfidence.MEDIUM,
                        relPath, i + 1, line.trim(),
                        "Exempted endpoints rely solely on manual server-side validation for tampering/injection defense.",
                        "Narrow exemptions to exact parameter names and ensure strict server-side validation.",
                        "https://owasp.org/Top10/A03_2021-Injection/"
                ));
            }
        }
    }

    private void inspectPomXml(String relPath, List<String> lines, List<NormalizedFinding> findings) {
        String content = String.join("\n", lines);
        Set<String> foundGroups = new LinkedHashSet<>();
        if (content.contains("<artifactId>commons-lang</artifactId>") && content.contains("<artifactId>commons-lang3</artifactId>")) {
            foundGroups.add("commons-lang (2.x) + commons-lang3");
        }
        if (content.contains("<artifactId>commons-collections</artifactId>") && content.contains("<artifactId>commons-collections4</artifactId>")) {
            foundGroups.add("commons-collections (3.x) + commons-collections4");
        }
        if (content.contains("<artifactId>jackson-mapper-asl</artifactId>") && content.contains("<artifactId>jackson-databind</artifactId>")) {
            foundGroups.add("jackson-mapper-asl (1.x EOL) + jackson-databind (2.x)");
        }
        if (content.contains("<artifactId>commons-httpclient</artifactId>") && content.contains("<artifactId>httpclient</artifactId>")) {
            foundGroups.add("commons-httpclient (3.x EOL) + httpclient (4.x)");
        }
        for (String dup : foundGroups) {
            findings.add(new NormalizedFinding(
                    TOOL_NAME, "CG-POM-LEGACY-DUPLICATE",
                    "Duplicate/legacy library family in pom.xml: " + dup,
                    "Both legacy/EOL and modern major versions of this library family are declared.",
                    "SCA_DEPENDENCY", FindingSeverity.MEDIUM, FindingConfidence.HIGH,
                    relPath, 1, dup,
                    "Legacy 1.x/2.x/3.x Java libraries carry unpatched CVEs and increase attack surface and dependency conflicts.",
                    "Migrate remaining usages to the supported modern artifact and exclude the legacy JAR. Run Trivy/OWASP Dependency-Check for full CVE list.",
                    "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"
            ));
        }
        if (content.contains("<artifactId>itextpdf</artifactId>") && content.contains("<version>5.")) {
            findings.add(new NormalizedFinding(
                    TOOL_NAME, "CG-POM-AGPL-LICENSE",
                    "Copyleft license review: iText PDF 5.x (AGPL)",
                    "pom.xml declares com.itextpdf:itextpdf 5.x which uses AGPL licensing unless commercially licensed.",
                    "LICENSE_RISK", FindingSeverity.LOW, FindingConfidence.HIGH,
                    relPath, 1, "com.itextpdf:itextpdf:5.x",
                    "Potential licensing compliance obligation if commercial license is not held.",
                    "Verify commercial license status or migrate remaining usages to OpenPDF (LGPL/MPL) / Apache PDFBox.",
                    "https://itextpdf.com/how-buy/AGPLv3-license"
            ));
        }
    }

    private boolean isInSkippedDir(Path workspace, Path file) {
        Path rel = workspace.relativize(file);
        for (int i = 0; i < rel.getNameCount() - 1; i++) {
            String segment = rel.getName(i).toString().toLowerCase(Locale.ROOT);
            if (SKIP_DIRS.contains(segment)) {
                return true;
            }
        }
        return false;
    }

    private boolean endsWithAny(String name, Set<String> exts) {
        for (String ext : exts) {
            if (name.endsWith(ext)) return true;
        }
        return false;
    }

    private List<String> readLinesSafely(Path file) {
        try {
            return Files.readAllLines(file, StandardCharsets.UTF_8);
        } catch (IOException ex) {
            return List.of();
        }
    }

    private boolean isI18nBundle(String relPath, String lowerName) {
        if (!lowerName.endsWith(".properties")) return false;
        String lowerPath = relPath.toLowerCase(Locale.ROOT);
        return lowerName.startsWith("messages")
                || lowerName.startsWith("validationmessages")
                || lowerName.startsWith("applicationmessages")
                || lowerName.startsWith("labels")
                || lowerName.startsWith("errors")
                || lowerPath.contains("/i18n/")
                || lowerPath.startsWith("i18n/");
    }

    private List<String> loadCyberGuardIgnore(Path workspace) {
        Path ignoreFile = workspace.resolve(".cyberguardignore");
        if (!Files.isRegularFile(ignoreFile)) {
            return List.of();
        }
        List<String> patterns = new ArrayList<>();
        for (String raw : readLinesSafely(ignoreFile)) {
            String trimmed = raw.trim().replace('\\', '/');
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
            if (trimmed.startsWith("/")) trimmed = trimmed.substring(1);
            patterns.add(trimmed.toLowerCase(Locale.ROOT));
        }
        return patterns;
    }

    private boolean matchesIgnore(String relPath, List<String> patterns) {
        if (patterns.isEmpty()) return false;
        String lower = relPath.toLowerCase(Locale.ROOT);
        String fileName = lower.contains("/") ? lower.substring(lower.lastIndexOf('/') + 1) : lower;
        for (String pat : patterns) {
            if (pat.endsWith("/")) {
                if (lower.startsWith(pat) || lower.contains("/" + pat)) return true;
            } else if (pat.contains("*")) {
                String regex = "^" + Pattern.quote(pat)
                        .replace("**", "\\E.*\\Q")
                        .replace("*", "\\E[^/]*\\Q") + "$";
                regex = regex.replace("\\Q\\E", "");
                if (lower.matches(regex) || fileName.matches(regex)) return true;
            } else {
                if (lower.equals(pat) || fileName.equals(pat) || lower.startsWith(pat + "/") || lower.contains("/" + pat + "/")) {
                    return true;
                }
            }
        }
        return false;
    }
}
