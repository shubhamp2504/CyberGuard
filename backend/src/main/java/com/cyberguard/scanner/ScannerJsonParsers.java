package com.cyberguard.scanner;

import com.cyberguard.finding.FindingConfidence;
import com.cyberguard.finding.FindingSeverity;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.List;

public final class ScannerJsonParsers {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private ScannerJsonParsers() {
    }

    public static List<NormalizedFinding> parseGitleaksJson(String json) {
        List<NormalizedFinding> findings = new ArrayList<>();
        if (json == null || json.isBlank() || json.trim().equals("null")) {
            return findings;
        }
        try {
            JsonNode root = MAPPER.readTree(json);
            if (!root.isArray()) {
                return findings;
            }
            for (JsonNode item : root) {
                String ruleId = text(item, "RuleID", "gitleaks-secret");
                String desc = text(item, "Description", "Exposed secret detected by Gitleaks");
                String file = text(item, "File", null);
                Integer line = item.has("StartLine") && item.get("StartLine").isInt()
                        ? item.get("StartLine").asInt() : null;
                String secret = text(item, "Secret", "");
                String masked = SecretRedactor.maskToken(secret);

                findings.add(new NormalizedFinding(
                        "GITLEAKS",
                        ruleId,
                        "Exposed secret: " + desc,
                        desc + " (evidence masked to prevent credential exposure).",
                        "SECRETS",
                        FindingSeverity.HIGH,
                        FindingConfidence.HIGH,
                        file,
                        line,
                        "Match redacted: " + masked,
                        "Exposed credentials can allow unauthorised access to repositories, APIs, databases, or internal services.",
                        "Revoke and rotate the credential immediately, remove it from source/history, and inject it via a secret manager or environment variable.",
                        "https://github.com/gitleaks/gitleaks"
                ));
            }
        } catch (Exception ex) {
            throw new IllegalArgumentException("Failed to parse Gitleaks JSON output.", ex);
        }
        return findings;
    }

    public static List<NormalizedFinding> parseTrivyJson(String json) {
        List<NormalizedFinding> findings = new ArrayList<>();
        if (json == null || json.isBlank()) {
            return findings;
        }
        try {
            JsonNode root = MAPPER.readTree(json);
            JsonNode results = root.path("Results");
            if (!results.isArray()) {
                return findings;
            }
            for (JsonNode res : results) {
                String target = text(res, "Target", null);
                JsonNode vulns = res.path("Vulnerabilities");
                if (vulns.isArray()) {
                    for (JsonNode v : vulns) {
                        String vulnId = text(v, "VulnerabilityID", "TRIVY-VULN");
                        String pkg = text(v, "PkgName", "unknown-package");
                        String installed = text(v, "InstalledVersion", "unknown");
                        String fixed = text(v, "FixedVersion", "no fixed version reported");
                        String title = text(v, "Title", vulnId + " in " + pkg);
                        String desc = text(v, "Description", "Vulnerable dependency detected by Trivy.");
                        FindingSeverity severity = mapSeverity(text(v, "Severity", "MEDIUM"));
                        String refUrl = text(v, "PrimaryURL", null);

                        findings.add(new NormalizedFinding(
                                "TRIVY",
                                vulnId,
                                truncate(title, 280),
                                truncate(desc, 1800),
                                "SCA_DEPENDENCY",
                                severity,
                                FindingConfidence.HIGH,
                                target,
                                null,
                                "Package: " + pkg + " | Installed: " + installed + " | Fixed: " + fixed,
                                "Known vulnerabilities in third-party dependencies may be exploitable depending on application reachability.",
                                "Upgrade " + pkg + " from " + installed + " to " + fixed + " (or apply vendor mitigation) and re-run dependency checks.",
                                refUrl
                        ));
                    }
                }
                JsonNode misconfigs = res.path("Misconfigurations");
                if (misconfigs.isArray()) {
                    for (JsonNode m : misconfigs) {
                        String id = text(m, "ID", "TRIVY-MISCONFIG");
                        String title = text(m, "Title", "Configuration issue");
                        String desc = text(m, "Description", "Insecure configuration detected.");
                        String resolution = text(m, "Resolution", "Review and harden configuration.");
                        FindingSeverity severity = mapSeverity(text(m, "Severity", "MEDIUM"));
                        String refUrl = text(m, "PrimaryURL", null);

                        findings.add(new NormalizedFinding(
                                "TRIVY",
                                id,
                                truncate(title, 280),
                                truncate(desc, 1800),
                                "CONFIG_MISCONFIG",
                                severity,
                                FindingConfidence.MEDIUM,
                                target,
                                null,
                                SecretRedactor.redactText(text(m, "Message", title)),
                                "Insecure configuration defaults weaken defense-in-depth.",
                                truncate(resolution, 1800),
                                refUrl
                        ));
                    }
                }
            }
        } catch (Exception ex) {
            throw new IllegalArgumentException("Failed to parse Trivy JSON output.", ex);
        }
        return findings;
    }

    public static List<NormalizedFinding> parseSemgrepJson(String json) {
        List<NormalizedFinding> findings = new ArrayList<>();
        if (json == null || json.isBlank()) {
            return findings;
        }
        try {
            JsonNode root = MAPPER.readTree(json);
            JsonNode results = root.path("results");
            if (!results.isArray()) {
                return findings;
            }
            for (JsonNode r : results) {
                String checkId = text(r, "check_id", "semgrep-rule");
                String file = text(r, "path", null);
                Integer line = r.path("start").path("line").isInt() ? r.path("start").path("line").asInt() : null;
                JsonNode extra = r.path("extra");
                String message = text(extra, "message", "Static analysis rule match.");
                String rawSeverity = text(extra, "severity", "WARNING");
                FindingSeverity severity = switch (rawSeverity.toUpperCase()) {
                    case "ERROR" -> FindingSeverity.HIGH;
                    case "WARNING" -> FindingSeverity.MEDIUM;
                    default -> FindingSeverity.LOW;
                };
                String linesSnippet = SecretRedactor.redactText(text(extra, "lines", null));
                String metadataRef = null;
                JsonNode refs = extra.path("metadata").path("references");
                if (refs.isArray() && !refs.isEmpty()) {
                    metadataRef = refs.get(0).asText(null);
                }

                findings.add(new NormalizedFinding(
                        "SEMGREP",
                        checkId,
                        truncate("Semgrep match: " + checkId, 280),
                        truncate(message, 1800),
                        "SAST",
                        severity,
                        FindingConfidence.MEDIUM,
                        file,
                        line,
                        linesSnippet,
                        "Potential code-level security weakness flagged by static analysis; confirm reachability and context before treating as exploitable.",
                        "Review the flagged line, apply parameterized APIs / safe encoding / hardened configuration as applicable, and add a regression test.",
                        metadataRef
                ));
            }
        } catch (Exception ex) {
            throw new IllegalArgumentException("Failed to parse Semgrep JSON output.", ex);
        }
        return findings;
    }

    private static FindingSeverity mapSeverity(String s) {
        return switch (s.toUpperCase()) {
            case "CRITICAL" -> FindingSeverity.CRITICAL;
            case "HIGH" -> FindingSeverity.HIGH;
            case "MEDIUM" -> FindingSeverity.MEDIUM;
            case "LOW" -> FindingSeverity.LOW;
            default -> FindingSeverity.INFORMATIONAL;
        };
    }

    private static String text(JsonNode node, String field, String fallback) {
        JsonNode child = node.path(field);
        return child.isMissingNode() || child.isNull() ? fallback : child.asText(fallback);
    }

    private static String truncate(String val, int max) {
        if (val == null) return null;
        return val.length() <= max ? val : val.substring(0, max);
    }
}
