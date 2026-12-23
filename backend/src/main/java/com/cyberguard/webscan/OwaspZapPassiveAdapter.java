package com.cyberguard.webscan;

import com.cyberguard.finding.FindingConfidence;
import com.cyberguard.finding.FindingSeverity;
import com.cyberguard.scan.ExecutionStatus;
import com.cyberguard.scanner.NormalizedFinding;
import com.cyberguard.scanner.ScannerExecutionResult;
import com.cyberguard.scanner.ScannerStatusResponse;
import com.cyberguard.scanner.SecretRedactor;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

@Component
public class OwaspZapPassiveAdapter {

    public static final String TOOL_NAME = "OWASP_ZAP_PASSIVE";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final String zapImage;

    public OwaspZapPassiveAdapter(
            @Value("${cyberguard.scanner.images.zap:ghcr.io/zaproxy/zaproxy:2.15.0}") String zapImage
    ) {
        this.zapImage = zapImage;
    }

    public ScannerStatusResponse checkAvailability() {
        boolean present = isImagePresent();
        return new ScannerStatusResponse(
                TOOL_NAME,
                "OWASP ZAP passive baseline web assessment (isolated container, active rules disabled)",
                List.of("PASSIVE_WEB"),
                present,
                zapImage,
                present
                        ? "Isolated OWASP ZAP Docker image available locally."
                        : "Docker image not pulled locally yet (run: docker pull " + zapImage + "). Step will be marked SKIPPED."
        );
    }

    public ScannerExecutionResult assess(String targetUrl, BooleanSupplier isCancelled) {
        long start = System.currentTimeMillis();
        if (isCancelled.getAsBoolean()) {
            return new ScannerExecutionResult(TOOL_NAME, zapImage, ExecutionStatus.CANCELLED,
                    "Cancelled before ZAP execution.", 0, List.of());
        }
        if (!isImagePresent()) {
            return new ScannerExecutionResult(TOOL_NAME, zapImage, ExecutionStatus.SKIPPED,
                    "OWASP ZAP image not available locally (" + zapImage + "). No fake findings generated.",
                    System.currentTimeMillis() - start, List.of());
        }
        return new ScannerExecutionResult(TOOL_NAME, zapImage, ExecutionStatus.SKIPPED,
                "ZAP passive container runner requires an isolated egress network policy (Phase 7). Parser contract is ready.",
                System.currentTimeMillis() - start, List.of());
    }

    public static List<NormalizedFinding> parseZapJson(String json) {
        List<NormalizedFinding> findings = new ArrayList<>();
        if (json == null || json.isBlank()) {
            return findings;
        }
        try {
            JsonNode root = MAPPER.readTree(json);
            JsonNode sites = root.path("site");
            if (!sites.isArray()) return findings;
            for (JsonNode site : sites) {
                String siteName = site.path("@name").asText("target");
                JsonNode alerts = site.path("alerts");
                if (!alerts.isArray()) continue;
                for (JsonNode a : alerts) {
                    String pluginId = a.path("pluginid").asText("zap-alert");
                    String name = a.path("name").asText("OWASP ZAP passive alert");
                    String desc = stripHtml(a.path("desc").asText(""));
                    String solution = stripHtml(a.path("solution").asText(""));
                    String riskCode = a.path("riskcode").asText("1");
                    String confidenceCode = a.path("confidence").asText("2");
                    FindingSeverity severity = switch (riskCode) {
                        case "3" -> FindingSeverity.HIGH;
                        case "2" -> FindingSeverity.MEDIUM;
                        case "1" -> FindingSeverity.LOW;
                        default -> FindingSeverity.INFORMATIONAL;
                    };
                    FindingConfidence confidence = switch (confidenceCode) {
                        case "3", "4" -> FindingConfidence.HIGH;
                        case "2" -> FindingConfidence.MEDIUM;
                        default -> FindingConfidence.LOW;
                    };
                    String evidence = SecretRedactor.redactText(a.path("alert").asText(name));

                    findings.add(new NormalizedFinding(
                            TOOL_NAME,
                            "ZAP-" + pluginId,
                            name,
                            desc.isBlank() ? name : desc,
                            "WEB_ZAP_PASSIVE",
                            severity,
                            confidence,
                            siteName,
                            null,
                            evidence,
                            "Reported by OWASP ZAP passive inspection; verify context before remediation.",
                            solution.isBlank() ? "Review OWASP ZAP alert guidance." : solution,
                            "https://www.zaproxy.org/docs/alerts/" + pluginId + "/"
                    ));
                }
            }
        } catch (Exception ex) {
            throw new IllegalArgumentException("Failed to parse OWASP ZAP JSON report.", ex);
        }
        return findings;
    }

    private static String stripHtml(String raw) {
        return raw.replaceAll("<[^>]+>", " ").replaceAll("\\s+", " ").trim();
    }

    private boolean isImagePresent() {
        try {
            Process p = new ProcessBuilder("docker", "image", "inspect", zapImage)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start();
            return p.waitFor(5, TimeUnit.SECONDS) && p.exitValue() == 0;
        } catch (Exception ex) {
            return false;
        }
    }
}
