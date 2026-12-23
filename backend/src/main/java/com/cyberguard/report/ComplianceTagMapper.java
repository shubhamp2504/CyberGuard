package com.cyberguard.report;

import com.cyberguard.finding.Finding;

import java.util.ArrayList;
import java.util.List;

/**
 * Deterministic compliance/audit review tag mapper.
 * Tags are review aids only and do NOT represent formal certification.
 */
public final class ComplianceTagMapper {

    private ComplianceTagMapper() {
    }

    public static List<String> tagsFor(Finding f) {
        List<String> tags = new ArrayList<>();
        String rule = f.getRuleId() == null ? "" : f.getRuleId().toUpperCase();
        String cat = f.getCategory() == null ? "" : f.getCategory().toUpperCase();

        if (rule.contains("SECRET") || rule.contains("KEYSTORE") || cat.equals("SECRETS")) {
            tags.add("CWE-798");
            tags.add("OWASP A02:2021");
            tags.add("Audit: Secrets Hygiene");
        } else if (rule.contains("SQL")) {
            tags.add("CWE-89");
            tags.add("OWASP A03:2021");
            tags.add("Audit: Injection Review");
        } else if (rule.contains("DOM-SINK")) {
            tags.add("CWE-79");
            tags.add("OWASP A03:2021");
            tags.add("Audit: XSS / Encoding");
        } else if (rule.contains("RISKY-API")) {
            tags.add("CWE-78/502");
            tags.add("OWASP A08:2021");
            tags.add("Audit: Exec / Deserialization");
        } else if (rule.contains("COOKIE")) {
            tags.add("CWE-614/1004");
            tags.add("OWASP A05:2021");
            tags.add("Audit: Session Hardening");
        } else if (cat.equals("TRANSPORT_TLS")) {
            tags.add("CWE-319/326");
            tags.add("OWASP A02:2021");
            tags.add("Audit: Transport / TLS");
        } else if (cat.equals("SCA_DEPENDENCY")) {
            tags.add("CWE-1104");
            tags.add("OWASP A06:2021");
            tags.add("Audit: Dependency Lifecycle");
        } else if (cat.equals("LICENSE_RISK")) {
            tags.add("Audit: License Compliance");
        } else if (cat.equals("WEB_CORS") || cat.equals("WEB_HEADERS") || cat.equals("CONFIG_MISCONFIG")
                || cat.equals("INFO_DISCLOSURE")) {
            tags.add("CWE-16");
            tags.add("OWASP A05:2021");
            tags.add("Audit: Security Misconfiguration");
        } else if (cat.equals("API_OBSERVATION")) {
            tags.add("OWASP API4:2023 (Observation)");
        } else {
            tags.add("OWASP Review");
        }
        return tags;
    }
}
