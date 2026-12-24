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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.stream.Stream;

@Component
public class OwaspZapPassiveAdapter {

    public static final String TOOL_NAME = "OWASP_ZAP_PASSIVE";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final long TIMEOUT_SECONDS = 180;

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
                        ? "Isolated OWASP ZAP passive baseline container ready (SSRF-guarded prior to launch; active scan disabled)."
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

        Path reportDir = null;
        try {
            reportDir = Files.createTempDirectory("cyberguard-zap-");
            Path reportFile = reportDir.resolve("zap-report.json");

            List<String> command = List.of(
                    "docker", "run", "--rm",
                    "--memory", "1g",
                    "--cpus", "2",
                    "-v", reportDir.toAbsolutePath().normalize() + ":/zap/wrk:rw",
                    zapImage,
                    "zap-baseline.py",
                    "-t", targetUrl,
                    "-J", "zap-report.json",
                    "-I",
                    "-m", "1",
                    "-T", "2"
            );

            Process process = new ProcessBuilder(command).redirectErrorStream(false).start();
            ByteArrayOutputStream stderr = new ByteArrayOutputStream();
            Thread outDrain = new Thread(() -> discard(process.getInputStream()));
            Thread errDrain = new Thread(() -> drainBounded(process.getErrorStream(), stderr, 256 * 1024));
            outDrain.start();
            errDrain.start();

            boolean finished = process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                return new ScannerExecutionResult(TOOL_NAME, zapImage, ExecutionStatus.FAILED,
                        "OWASP ZAP passive baseline timed out after " + TIMEOUT_SECONDS + "s.",
                        System.currentTimeMillis() - start, List.of());
            }
            outDrain.join(2000);
            errDrain.join(2000);

            if (!Files.isRegularFile(reportFile)) {
                String safeErr = SecretRedactor.redactText(stderr.toString(StandardCharsets.UTF_8).trim());
                if (safeErr.length() > 350) safeErr = safeErr.substring(0, 350) + "...";
                return new ScannerExecutionResult(TOOL_NAME, zapImage, ExecutionStatus.FAILED,
                        "OWASP ZAP did not produce a JSON report (exit=" + process.exitValue() + ")"
                                + (safeErr.isBlank() ? "." : ": " + safeErr),
                        System.currentTimeMillis() - start, List.of());
            }

            String json = Files.readString(reportFile, StandardCharsets.UTF_8);
            List<NormalizedFinding> findings = parseZapJson(json);
            return new ScannerExecutionResult(TOOL_NAME, zapImage, ExecutionStatus.COMPLETED,
                    "Completed passive baseline via isolated ZAP container; findings=" + findings.size(),
                    System.currentTimeMillis() - start, findings);
        } catch (Exception ex) {
            return new ScannerExecutionResult(TOOL_NAME, zapImage, ExecutionStatus.FAILED,
                    "OWASP ZAP passive container failed: " + SecretRedactor.redactText(String.valueOf(ex.getMessage())),
                    System.currentTimeMillis() - start, List.of());
        } finally {
            if (reportDir != null) {
                deleteRecursively(reportDir);
            }
        }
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

    private static void discard(InputStream in) {
        try {
            byte[] buf = new byte[4096];
            while (in.read(buf) != -1) {
                // discard
            }
        } catch (IOException ignored) {
            // stream closed
        }
    }

    private static void drainBounded(InputStream in, ByteArrayOutputStream out, int maxBytes) {
        try {
            byte[] buf = new byte[4096];
            int total = 0;
            int read;
            while ((read = in.read(buf)) != -1) {
                if (total < maxBytes) {
                    int allowed = Math.min(read, maxBytes - total);
                    out.write(buf, 0, allowed);
                    total += allowed;
                }
            }
        } catch (IOException ignored) {
            // stream closed
        }
    }

    private static void deleteRecursively(Path dir) {
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException ignored) {
                    // best-effort temp cleanup
                }
            });
        } catch (IOException ignored) {
            // best-effort temp cleanup
        }
    }
}
