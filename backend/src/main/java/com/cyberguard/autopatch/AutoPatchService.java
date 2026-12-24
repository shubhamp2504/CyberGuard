package com.cyberguard.autopatch;

import com.cyberguard.common.ApiException;
import com.cyberguard.finding.Finding;
import com.cyberguard.scanner.SecretRedactor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Phase 1 Safe Auto-Remediation Patch Engine.
 *
 * Guarantees:
 * - Deterministic Tier A fixes only (no silent business-logic rewrites).
 * - Tier B inserts concise, idempotent review/fix comments directly above flagged lines without altering runtime logic.
 * - Tier C secret properties require explicit user opt-in + env-var confirmation, and raw secret values are ALWAYS redacted
 *   from browser diffs, unified .patch output, and summary reports.
 * - Never writes to any Git branch; outputs a downloadable patched ZIP + CYBERGUARD_REMEDIATION.patch + summary checklist.
 */
@Service
public class AutoPatchService {

    public static final int MAX_BATCH_SIZE = 25;
    private static final long MAX_TEXT_FILE_BYTES = 5L * 1024 * 1024;
    private static final Pattern SAFE_ENV_VAR = Pattern.compile("^[A-Z][A-Z0-9_]{2,63}$");
    private static final Pattern PROP_LINE = Pattern.compile("^(\\s*([A-Za-z0-9._\\-]+)\\s*[=:]\\s*)(.*)$");
    private static final Set<String> COMMENTABLE_EXTS = Set.of(
            ".java", ".js", ".jsx", ".ts", ".tsx", ".xml", ".jsp", ".properties", ".env", ".yml", ".yaml"
    );

    public record EligibilityItem(
            UUID findingId,
            String ruleId,
            String severity,
            String filePath,
            Integer lineNumber,
            String tier,
            String suggestedEnvVar,
            String explanation
    ) {}

    public record PackagedPatchZip(
            Path zipFilePath,
            PatchPreviewResponse preview,
            List<UUID> appliedFindingIds
    ) {}

    public List<EligibilityItem> checkEligibility(List<Finding> findings) {
        List<EligibilityItem> items = new ArrayList<>();
        for (Finding f : findings) {
            RuleClassification c = classify(f);
            items.add(new EligibilityItem(
                    f.getId(),
                    f.getRuleId(),
                    f.getSeverity().name(),
                    f.getFilePath(),
                    f.getLineNumber(),
                    c.tier(),
                    c.suggestedEnvVar(),
                    c.explanation()
            ));
        }
        return items;
    }

    public PatchPreviewResponse preview(Path workspace, List<Finding> findings, AutoPatchRequest request) {
        return executeOnWorkspace(workspace, findings, request, false).preview();
    }

    public PackagedPatchZip applyAndPackageZip(Path workspace, List<Finding> findings, AutoPatchRequest request, String sourceName) {
        return executeOnWorkspace(workspace, findings, request, true);
    }

    private PackagedPatchZip executeOnWorkspace(Path workspace, List<Finding> findings, AutoPatchRequest request, boolean buildZip) {
        if (findings.size() > MAX_BATCH_SIZE) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "Maximum " + MAX_BATCH_SIZE + " findings per remediation batch. Split into smaller batches for safer review.");
        }

        Map<Path, FileBuffer> buffers = new LinkedHashMap<>();
        List<PatchPreviewResponse.PatchItemResult> results = new ArrayList<>();
        List<UUID> appliedIds = new ArrayList<>();
        Set<Path> redactedFiles = new LinkedHashSet<>();

        // Process highest line numbers first within each file so inserted comment lines do not shift earlier line targets.
        List<Finding> ordered = new ArrayList<>(findings);
        ordered.sort(Comparator
                .comparing((Finding f) -> f.getFilePath() == null ? "" : f.getFilePath())
                .thenComparing((Finding f) -> f.getLineNumber() == null ? 0 : f.getLineNumber(), Comparator.reverseOrder()));

        int applicable = 0;
        int blocked = 0;
        int skipped = 0;
        boolean anySecretRedacted = false;

        for (Finding f : ordered) {
            RuleClassification cls = classify(f);
            String shortId = f.getId().toString().substring(0, 8);
            String relPath = f.getFilePath() == null ? "" : f.getFilePath().replace('\\', '/').trim();

            if ("BLOCKED".equals(cls.tier())) {
                blocked++;
                results.add(new PatchPreviewResponse.PatchItemResult(
                        f.getId(), f.getRuleId(), f.getSeverity().name(), cls.tier(), "BLOCKED",
                        relPath.isEmpty() ? null : relPath, f.getLineNumber(), cls.suggestedEnvVar(),
                        null, cls.explanation(), null, false
                ));
                continue;
            }

            if (relPath.isEmpty() || f.getLineNumber() == null || f.getLineNumber() < 1) {
                skipped++;
                results.add(new PatchPreviewResponse.PatchItemResult(
                        f.getId(), f.getRuleId(), f.getSeverity().name(), cls.tier(), "SKIPPED",
                        relPath.isEmpty() ? null : relPath, f.getLineNumber(), cls.suggestedEnvVar(),
                        null, "Finding has no exact file path or line number.", null, false
                ));
                continue;
            }

            Path target = resolveSafeFile(workspace, relPath);
            if (target == null) {
                skipped++;
                results.add(new PatchPreviewResponse.PatchItemResult(
                        f.getId(), f.getRuleId(), f.getSeverity().name(), cls.tier(), "SKIPPED",
                        relPath, f.getLineNumber(), cls.suggestedEnvVar(),
                        null, "File not found in uploaded archive or rejected for path safety.", null, false
                ));
                continue;
            }

            if (!hasSupportedExtension(relPath)) {
                skipped++;
                results.add(new PatchPreviewResponse.PatchItemResult(
                        f.getId(), f.getRuleId(), f.getSeverity().name(), cls.tier(), "SKIPPED",
                        relPath, f.getLineNumber(), cls.suggestedEnvVar(),
                        null, "Unsupported file type for automated patching.", null, false
                ));
                continue;
            }

            FileBuffer buf;
            try {
                buf = buffers.computeIfAbsent(target, p -> loadBuffer(p, relPath));
            } catch (Exception ex) {
                skipped++;
                results.add(new PatchPreviewResponse.PatchItemResult(
                        f.getId(), f.getRuleId(), f.getSeverity().name(), cls.tier(), "SKIPPED",
                        relPath, f.getLineNumber(), cls.suggestedEnvVar(),
                        null, "Could not safely read file as UTF-8 text (size or encoding limit).", null, false
                ));
                continue;
            }

            int idx = f.getLineNumber() - 1;
            if (idx < 0 || idx >= buf.workingLines.size()) {
                skipped++;
                results.add(new PatchPreviewResponse.PatchItemResult(
                        f.getId(), f.getRuleId(), f.getSeverity().name(), cls.tier(), "SKIPPED",
                        relPath, f.getLineNumber(), cls.suggestedEnvVar(),
                        null, "Line " + f.getLineNumber() + " does not exist in uploaded file (archive may not match scan).", null, false
                ));
                continue;
            }

            // Idempotency guard: skip if CyberGuard marker for this exact ruleId already sits above this line.
            if (idx > 0 && buf.workingLines.get(idx - 1).contains("CyberGuard [" + f.getRuleId())) {
                skipped++;
                results.add(new PatchPreviewResponse.PatchItemResult(
                        f.getId(), f.getRuleId(), f.getSeverity().name(), cls.tier(), "SKIPPED",
                        relPath, f.getLineNumber(), cls.suggestedEnvVar(),
                        null, "Already annotated with CyberGuard marker for " + f.getRuleId() + ".", null, false
                ));
                continue;
            }

            String originalLine = buf.workingLines.get(idx);
            String indent = leadingWhitespace(originalLine);
            SinglePatchOutcome outcome = applyRuleRecipe(f, cls, shortId, relPath, originalLine, indent, request);

            if (!outcome.applied()) {
                if (outcome.blocked()) {
                    blocked++;
                    results.add(new PatchPreviewResponse.PatchItemResult(
                            f.getId(), f.getRuleId(), f.getSeverity().name(), cls.tier(), "BLOCKED",
                            relPath, f.getLineNumber(), outcome.suggestedEnvVar(),
                            null, outcome.reason(), null, false
                    ));
                } else {
                    skipped++;
                    results.add(new PatchPreviewResponse.PatchItemResult(
                            f.getId(), f.getRuleId(), f.getSeverity().name(), cls.tier(), "SKIPPED",
                            relPath, f.getLineNumber(), outcome.suggestedEnvVar(),
                            null, outcome.reason(), null, false
                    ));
                }
                continue;
            }

            // Apply to buffer (comment above line + optional modified line)
            if (outcome.replacementLine() != null) {
                buf.workingLines.set(idx, outcome.replacementLine());
            }
            if (outcome.commentLine() != null) {
                buf.workingLines.add(idx, outcome.commentLine());
            }
            buf.modified = true;
            if (outcome.secretRedacted()) {
                anySecretRedacted = true;
                redactedFiles.add(target);
            }
            buf.redactedLineIndices.addAll(outcome.redactedOriginalLines(idx));

            String itemDiff = buildItemDiff(relPath, f.getLineNumber(), originalLine,
                    outcome.commentLine(), outcome.replacementLine(), outcome.secretRedacted(), outcome.redactedBeforeDisplay());

            applicable++;
            appliedIds.add(f.getId());
            results.add(new PatchPreviewResponse.PatchItemResult(
                    f.getId(), f.getRuleId(), f.getSeverity().name(), cls.tier(), "WILL_APPLY",
                    relPath, f.getLineNumber(), outcome.suggestedEnvVar(),
                    outcome.commentLine(), outcome.reason(), itemDiff, outcome.secretRedacted()
            ));
        }

        // Restore original request order for UI display readability
        Map<UUID, Integer> orderMap = new LinkedHashMap<>();
        for (int i = 0; i < findings.size(); i++) {
            orderMap.put(findings.get(i).getId(), i);
        }
        results.sort(Comparator.comparingInt(r -> orderMap.getOrDefault(r.findingId(), Integer.MAX_VALUE)));

        StringBuilder combinedDiff = new StringBuilder();
        for (FileBuffer buf : buffers.values()) {
            if (!buf.modified) continue;
            if (!combinedDiff.isEmpty()) combinedDiff.append('\n');
            combinedDiff.append(buildFileUnifiedDiff(buf, redactedFiles.contains(buf.path)));
        }

        String diffText = combinedDiff.toString();
        String sha256 = sha256Hex(diffText);

        PatchPreviewResponse preview = new PatchPreviewResponse(
                findings.size(),
                applicable,
                blocked,
                skipped,
                anySecretRedacted,
                sha256,
                diffText,
                results
        );

        Path zipFilePath = null;
        if (buildZip) {
            for (FileBuffer buf : buffers.values()) {
                if (buf.modified) {
                    writeBuffer(buf);
                }
            }
            String summaryMd = buildSummaryMarkdown(preview);
            zipFilePath = createPatchedZipFile(workspace, diffText, summaryMd);
        }

        return new PackagedPatchZip(zipFilePath, preview, appliedIds);
    }

    private RuleClassification classify(Finding f) {
        String rule = f.getRuleId() == null ? "" : f.getRuleId().toUpperCase(Locale.ROOT);
        String rawRule = f.getRuleId() == null ? "UNKNOWN" : f.getRuleId();
        String file = f.getFilePath() == null ? "" : f.getFilePath();

        if (rule.equals("CG-WEBXML-COOKIE-SECURE-DISABLED") || rule.equals("CG-WEBXML-INSECURE-COOKIE")) {
            return new RuleClassification("AUTO_SAFE", "CWE-614", null,
                    "Deterministic XML fix: enables <secure>true</secure> on session cookies with comment.");
        }
        if (rule.equals("CG-WEBXML-DEV-PROFILE")) {
            return new RuleClassification("REVIEW_REQUIRED", "CWE-489", null,
                    "Switches hardcoded 'dev' profile to 'prod' with override comment; verify staging/local JVM args.");
        }
        if (rule.equals("CG-SECRET-PROPERTY")) {
            String suggested = suggestEnvVarFromEvidence(f.getRedactedEvidence(), f.getTitle());
            return new RuleClassification("OPT_IN_SECRET", "CWE-798", suggested,
                    "Opt-in only: replaces literal value with ${" + suggested + "}. Must rotate secret & configure env var before deploy.");
        }
        if (rule.equals("CG-SECRET-TOKEN") || rule.equals("CG-KEYSTORE-EMBEDDED")
                || "GITLEAKS".equalsIgnoreCase(f.getToolName())) {
            return new RuleClassification("BLOCKED", "CWE-798", null,
                    "Tier C: rotate/revoke credential or move keystore (.pfx/.jks) outside source control manually.");
        }
        if ("TRIVY".equalsIgnoreCase(f.getToolName()) && rule.startsWith("CVE-")) {
            return new RuleClassification("BLOCKED", rule, null,
                    "Dependency CVE upgrade requires build/compatibility verification (planned for Phase 3 OpenRewrite recipes).");
        }
        if (rule.contains("SQL")) {
            return new RuleClassification("REVIEW_REQUIRED", "CWE-89", null,
                    "Adds CWE-89 review/fix marker above line without altering runtime SQL behavior.");
        }
        if (rule.contains("DOM") || rule.contains("XSS")) {
            return new RuleClassification("REVIEW_REQUIRED", "CWE-79", null,
                    "Adds CWE-79 review/fix marker above line without breaking intentional HTML rendering.");
        }
        if (rule.contains("RISKY-API") || rule.contains("COMMAND")) {
            return new RuleClassification("REVIEW_REQUIRED", "CWE-78", null,
                    "Adds OS command/API safety marker above line preserving business logic.");
        }
        if (rule.contains("DESERIAL")) {
            return new RuleClassification("REVIEW_REQUIRED", "CWE-502", null,
                    "Adds deserialization allowlist marker above line preserving business logic.");
        }
        if (rule.contains("WEAK-HASH") || rule.contains("WEAK-CIPHER")) {
            return new RuleClassification("REVIEW_REQUIRED", "CWE-327", null,
                    "Adds cryptography upgrade marker above line preserving existing protocol compatibility.");
        }
        if (rule.contains("XXE")) {
            return new RuleClassification("REVIEW_REQUIRED", "CWE-611", null,
                    "Adds XXE hardening flag checklist comment above XML parser factory.");
        }
        if (rule.contains("TLS") || rule.contains("TRUST-ALL")) {
            return new RuleClassification("REVIEW_REQUIRED", "CWE-295", null,
                    "Adds TLS certificate verification warning comment above hostname verifier.");
        }
        if (rule.contains("CORS")) {
            return new RuleClassification("REVIEW_REQUIRED", "CWE-942", null,
                    "Adds CORS origin restriction comment above @CrossOrigin annotation.");
        }
        if (rule.contains("HDIV")) {
            return new RuleClassification("REVIEW_REQUIRED", "CWE-20", null,
                    "Adds HDIV validation hardening XML comment above flagged rule.");
        }
        if (rule.contains("POM-LEGACY-DUPLICATE")) {
            return new RuleClassification("REVIEW_REQUIRED", "CWE-1104", null,
                    "Adds Maven upgrade review comment in pom.xml without deleting dependencies.");
        }
        if (rule.contains("POM-AGPL-LICENSE")) {
            return new RuleClassification("REVIEW_REQUIRED", "LICENSE", null,
                    "Adds license review XML comment in pom.xml.");
        }
        if (file.isBlank()) {
            return new RuleClassification("BLOCKED", rawRule, null, "No source file path recorded for this finding.");
        }
        return new RuleClassification("REVIEW_REQUIRED", rawRule, null,
                "Adds standardized CyberGuard review comment above the flagged line preserving business logic.");
    }

    private SinglePatchOutcome applyRuleRecipe(
            Finding f,
            RuleClassification cls,
            String shortId,
            String relPath,
            String originalLine,
            String indent,
            AutoPatchRequest request
    ) {
        String ruleUpper = f.getRuleId() == null ? "" : f.getRuleId().toUpperCase(Locale.ROOT);
        String ext = extensionOf(relPath);

        // Tier A: web.xml cookie secure attribute
        if (ruleUpper.equals("CG-WEBXML-COOKIE-SECURE-DISABLED") || ruleUpper.equals("CG-WEBXML-INSECURE-COOKIE")) {
            String replacement = null;
            if (originalLine.contains("<secure>true</secure>") && originalLine.contains("<!--")) {
                replacement = indent + "<secure>true</secure>";
            } else if (originalLine.contains("<secure>false</secure>")) {
                replacement = originalLine.replace("<secure>false</secure>", "<secure>true</secure>");
            }
            if (replacement == null) {
                return SinglePatchOutcome.skip("Expected commented <secure>true</secure> or <secure>false</secure> not found on line.");
            }
            String comment = formatComment(ext, indent, f.getRuleId(), cls.cwe(), shortId,
                    "Enabled secure session cookie flag. Verify HTTPS-only access.");
            return SinglePatchOutcome.apply(comment, replacement, "Enabled <secure>true</secure> with comment.", false, null, cls.suggestedEnvVar());
        }

        // Tier B (code-editing config): web.xml hardcoded dev profile
        if (ruleUpper.equals("CG-WEBXML-DEV-PROFILE")) {
            if (!originalLine.contains("<param-value>dev</param-value>")) {
                return SinglePatchOutcome.skip("Expected <param-value>dev</param-value> not found on line.");
            }
            String replacement = originalLine.replace("<param-value>dev</param-value>", "<param-value>prod</param-value>");
            String comment = formatComment(ext, indent, f.getRuleId(), cls.cwe(), shortId,
                    "Switched hardcoded 'dev' profile to 'prod'; override via -Dspring.profiles.active for local dev.");
            return SinglePatchOutcome.apply(comment, replacement, "Updated active profile from 'dev' to 'prod' with override note.", false, null, cls.suggestedEnvVar());
        }

        // Tier C (opt-in secret externalization): CG-SECRET-PROPERTY
        if (ruleUpper.equals("CG-SECRET-PROPERTY")) {
            if (!request.confirmSecretExternalization()) {
                return SinglePatchOutcome.block(cls.suggestedEnvVar(),
                        "Tick confirmation checkbox to externalize to ${" + cls.suggestedEnvVar() + "} (you must rotate the secret before deploy).");
            }
            Matcher m = PROP_LINE.matcher(originalLine);
            if (!m.matches() || originalLine.trim().startsWith("#")) {
                return SinglePatchOutcome.skip("Line is no longer an active key=value property.");
            }
            String prefix = m.group(1);
            String key = m.group(2);
            String requestedEnv = request.secretEnvVarNames().getOrDefault(f.getId(), cls.suggestedEnvVar());
            String envVar = requestedEnv == null ? cls.suggestedEnvVar() : requestedEnv.trim().toUpperCase(Locale.ROOT);
            if (!SAFE_ENV_VAR.matcher(envVar).matches()) {
                return SinglePatchOutcome.block(cls.suggestedEnvVar(),
                        "Invalid env var name '" + envVar + "'. Use UPPER_SNAKE_CASE (3-64 chars, starting with A-Z).");
            }
            String replacement = prefix + "${" + envVar + "}";
            String comment = formatComment(ext, indent, f.getRuleId(), cls.cwe(), shortId,
                    "Externalized credential to ${" + envVar + "}. Rotate exposed value and inject via vault/CI.");
            String redactedBefore = indent + key + "=[REDACTED_SECRET]";
            return SinglePatchOutcome.apply(comment, replacement,
                    "Externalized '" + key + "' to ${" + envVar + "} (raw secret redacted from diff).",
                    true, redactedBefore, envVar);
        }

        // Tier B: comment-only remediation annotation (100% business-logic preserving)
        String guidanceNote = tailoredCommentBody(ruleUpper, f.getTitle());
        String comment = formatComment(ext, indent, f.getRuleId(), cls.cwe(), shortId, guidanceNote);
        return SinglePatchOutcome.apply(comment, null,
                "Inserted standardized inline review comment (business logic unchanged).",
                false, null, cls.suggestedEnvVar());
    }

    private String tailoredCommentBody(String ruleUpper, String title) {
        if (ruleUpper.contains("SQL")) {
            return "TODO replace string concatenation with PreparedStatement / NamedParameterJdbcTemplate bind params; allowlist dynamic ORDER BY.";
        }
        if (ruleUpper.contains("DOM") || ruleUpper.contains("XSS")) {
            return "TODO prefer textContent / safe encoding or sanitize HTML with DOMPurify before rendering untrusted data.";
        }
        if (ruleUpper.contains("COMMAND") || ruleUpper.contains("RISKY-API")) {
            return "TODO avoid dynamic OS commands / unsafe deserialization; use fixed argument lists or strict allowlist validation.";
        }
        if (ruleUpper.contains("DESERIAL")) {
            return "TODO replace ObjectInputStream.readObject() with JSON DTO parsing or enforce ObjectInputFilter allowlist.";
        }
        if (ruleUpper.contains("WEAK-HASH")) {
            return "TODO replace MD5/SHA-1 with SHA-256+ (integrity) or bcrypt/Argon2 (passwords) after checking peer compatibility.";
        }
        if (ruleUpper.contains("WEAK-CIPHER")) {
            return "TODO migrate weak cipher/ECB mode to AES/GCM/NoPadding with random IV.";
        }
        if (ruleUpper.contains("XXE")) {
            return "TODO disable external entities/DTDs (disallow-doctype-decl=true, FEATURE_SECURE_PROCESSING=true).";
        }
        if (ruleUpper.contains("TLS") || ruleUpper.contains("TRUST-ALL")) {
            return "TODO remove trust-all hostname verifier; configure proper CA truststore instead.";
        }
        if (ruleUpper.contains("CORS")) {
            return "TODO replace wildcard '*' origin with explicit trusted domain allowlist.";
        }
        if (ruleUpper.contains("HDIV-WEAK-CONFIG")) {
            return "TODO re-enable HDIV confidentiality / cookie integrity where compatible with portal flows.";
        }
        if (ruleUpper.contains("HDIV-VALIDATION-BYPASS")) {
            return "TODO narrow wildcard HDIV exemption to explicit parameter names and verify server-side validation.";
        }
        if (ruleUpper.contains("POM-LEGACY-DUPLICATE")) {
            return "TODO migrate remaining usages to supported modern library version and exclude legacy EOL artifact.";
        }
        if (ruleUpper.contains("POM-AGPL-LICENSE")) {
            return "TODO verify commercial license or plan migration to Apache PDFBox / OpenPDF.";
        }
        String safeTitle = SecretRedactor.redactText(title == null ? "Review security issue" : title);
        return "TODO review and remediate: " + (safeTitle.length() > 110 ? safeTitle.substring(0, 110) + "..." : safeTitle);
    }

    private String formatComment(String ext, String indent, String ruleId, String cwe, String shortId, String body) {
        String header = "CyberGuard [" + ruleId + " | " + cwe + " | " + shortId + "]: " + body;
        return switch (ext) {
            case ".xml" -> indent + "<!-- " + header.replace("--", "-") + " -->";
            case ".jsp" -> indent + "<%-- " + header.replace("--%>", "- %>") + " --%>";
            case ".properties", ".env", ".yml", ".yaml" -> indent + "# " + header;
            default -> indent + "// " + header;
        };
    }

    private String suggestEnvVarFromEvidence(String redactedEvidence, String title) {
        String base = "";
        if (redactedEvidence != null && redactedEvidence.contains("=")) {
            base = redactedEvidence.substring(0, redactedEvidence.indexOf('=')).trim();
        } else if (title != null && title.contains(":")) {
            base = title.substring(title.lastIndexOf(':') + 1).trim();
        }
        String normalized = base.replaceAll("[^A-Za-z0-9]+", "_")
                .replaceAll("^_+|_+$", "")
                .toUpperCase(Locale.ROOT);
        if (normalized.length() < 3 || !Character.isLetter(normalized.charAt(0))) {
            return "APP_SECRET_VALUE";
        }
        return normalized.length() > 56 ? normalized.substring(0, 56) : normalized;
    }

    private String buildItemDiff(
            String relPath,
            int lineNumber,
            String originalLine,
            String commentLine,
            String replacementLine,
            boolean secretRedacted,
            String redactedBeforeDisplay
    ) {
        StringBuilder sb = new StringBuilder();
        sb.append("--- a/").append(relPath).append('\n');
        sb.append("+++ b/").append(relPath).append('\n');
        int newCount = (commentLine != null ? 1 : 0) + 1;
        sb.append("@@ -").append(lineNumber).append(",1 +").append(lineNumber).append(',').append(newCount).append(" @@\n");
        String displayBefore = secretRedacted ? redactedBeforeDisplay : SecretRedactor.redactText(originalLine);
        if (replacementLine != null) {
            sb.append('-').append(displayBefore).append('\n');
            if (commentLine != null) sb.append('+').append(commentLine).append('\n');
            sb.append('+').append(replacementLine);
        } else {
            if (commentLine != null) sb.append('+').append(commentLine).append('\n');
            sb.append(' ').append(displayBefore);
        }
        return sb.toString();
    }

    private String buildFileUnifiedDiff(FileBuffer buf, boolean redactSecretsInFile) {
        StringBuilder sb = new StringBuilder();
        sb.append("--- a/").append(buf.relPath).append('\n');
        sb.append("+++ b/").append(buf.relPath).append('\n');
        if (redactSecretsInFile) {
            sb.append("# Note: Raw secret values in removed lines are redacted in this .patch; use the patched ZIP for direct file replacement.\n");
        }
        // Emit compact changed summary lines for readability without dumping entire files
        List<String> orig = buf.originalLines;
        List<String> work = buf.workingLines;
        int i = 0;
        int j = 0;
        while (i < orig.size() || j < work.size()) {
            if (i < orig.size() && j < work.size() && orig.get(i).equals(work.get(j))) {
                i++;
                j++;
                continue;
            }
            int hunkStartOrig = Math.max(0, i - 1);
            int hunkStartWork = Math.max(0, j - 1);
            List<String> hunkLines = new ArrayList<>();
            if (hunkStartOrig < i) {
                hunkLines.add(" " + safeDisplayLine(orig.get(hunkStartOrig), redactSecretsInFile));
            }
            while (i < orig.size() || j < work.size()) {
                if (i < orig.size() && j < work.size() && orig.get(i).equals(work.get(j))) {
                    break;
                }
                if (j < work.size() && isInsertedCyberGuardComment(work.get(j))) {
                    hunkLines.add("+" + work.get(j));
                    j++;
                } else if (i < orig.size() && j < work.size()) {
                    hunkLines.add("-" + safeDisplayLine(orig.get(i), redactSecretsInFile));
                    hunkLines.add("+" + work.get(j));
                    i++;
                    j++;
                } else if (j < work.size()) {
                    hunkLines.add("+" + work.get(j));
                    j++;
                } else {
                    hunkLines.add("-" + safeDisplayLine(orig.get(i), redactSecretsInFile));
                    i++;
                }
            }
            sb.append("@@ -").append(hunkStartOrig + 1).append(" +").append(hunkStartWork + 1).append(" @@\n");
            for (String l : hunkLines) {
                sb.append(l).append('\n');
            }
        }
        return sb.toString();
    }

    private String safeDisplayLine(String line, boolean redactPropValues) {
        if (redactPropValues) {
            Matcher m = PROP_LINE.matcher(line);
            if (m.matches() && !line.trim().startsWith("#")) {
                return leadingWhitespace(line) + m.group(2) + "=[REDACTED_SECRET]";
            }
        }
        return SecretRedactor.redactText(line);
    }

    private boolean isInsertedCyberGuardComment(String line) {
        String trimmed = line.trim();
        return (trimmed.startsWith("// CyberGuard [")
                || trimmed.startsWith("<!-- CyberGuard [")
                || trimmed.startsWith("<%-- CyberGuard [")
                || trimmed.startsWith("# CyberGuard ["));
    }

    private String buildSummaryMarkdown(PatchPreviewResponse preview) {
        StringBuilder sb = new StringBuilder();
        sb.append("# CyberGuard Phase 1 Remediation Summary\n\n");
        sb.append("- **Total selected:** ").append(preview.totalSelected()).append('\n');
        sb.append("- **Applied:** ").append(preview.applicableCount()).append('\n');
        sb.append("- **Blocked (manual action):** ").append(preview.blockedCount()).append('\n');
        sb.append("- **Skipped:** ").append(preview.skippedCount()).append('\n');
        sb.append("- **Patch SHA-256:** `").append(preview.patchSha256()).append("`\n");
        if (preview.containsRedactedSecrets()) {
            sb.append("\n> **IMPORTANT:** Secret values were externalized to `${ENV_VAR}` placeholders. ");
            sb.append("Rotate every exposed credential and inject the env vars in Vault / CI before deploying.\n");
        }
        sb.append("\n## Changes\n\n");
        sb.append("| Outcome | Tier | Rule | File:Line | Details |\n");
        sb.append("| :--- | :--- | :--- | :--- | :--- |\n");
        for (PatchPreviewResponse.PatchItemResult item : preview.items()) {
            String loc = (item.filePath() == null ? "n/a" : item.filePath())
                    + (item.lineNumber() != null ? ":" + item.lineNumber() : "");
            sb.append("| ").append(item.outcome())
                    .append(" | ").append(item.tier())
                    .append(" | `").append(item.ruleId()).append("`")
                    .append(" | `").append(loc).append("`")
                    .append(" | ").append(item.reason().replace("|", "/"))
                    .append(" |\n");
        }
        sb.append("\n## Next Steps\n\n");
        sb.append("1. Review `CYBERGUARD_REMEDIATION.patch` and every modified file before merging.\n");
        sb.append("2. Run your project's build and automated test suite.\n");
        sb.append("3. Apply to a new Git feature branch (never push directly to protected/main branches).\n");
        sb.append("4. Re-scan in CyberGuard after merge to confirm findings are truly resolved before marking `FIXED`.\n");
        return sb.toString();
    }

    private Path createPatchedZipFile(Path workspace, String combinedPatch, String summaryMd) {
        Path tempZip;
        try {
            tempZip = Files.createTempFile("cyberguard-patched-", ".zip");
        } catch (IOException ex) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "Failed to allocate temporary archive for patched ZIP.");
        }
        try (OutputStream fos = Files.newOutputStream(tempZip);
             ZipOutputStream zos = new ZipOutputStream(fos);
             Stream<Path> walk = Files.walk(workspace)) {
            List<Path> files = walk.filter(Files::isRegularFile).sorted().toList();
            for (Path file : files) {
                if (Files.isSymbolicLink(file)) continue;
                String rel = workspace.relativize(file).toString().replace('\\', '/');
                if (rel.equals("CYBERGUARD_REMEDIATION.patch") || rel.equals("CYBERGUARD_REMEDIATION_SUMMARY.md")) {
                    continue;
                }
                zos.putNextEntry(new ZipEntry(rel));
                try (InputStream in = Files.newInputStream(file)) {
                    in.transferTo(zos);
                }
                zos.closeEntry();
            }
            zos.putNextEntry(new ZipEntry("CYBERGUARD_REMEDIATION.patch"));
            zos.write(combinedPatch.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();

            zos.putNextEntry(new ZipEntry("CYBERGUARD_REMEDIATION_SUMMARY.md"));
            zos.write(summaryMd.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
            return tempZip;
        } catch (IOException ex) {
            try {
                Files.deleteIfExists(tempZip);
            } catch (IOException ignored) {
                // best effort
            }
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "Failed to package patched ZIP archive.");
        }
    }

    private Path resolveSafeFile(Path workspace, String relPath) {
        if (relPath.contains("\0") || relPath.startsWith("/") || relPath.startsWith("\\")) {
            return null;
        }
        Path candidate = workspace.resolve(relPath).normalize();
        if (!candidate.startsWith(workspace)) {
            return null;
        }
        if (!Files.isRegularFile(candidate, LinkOption.NOFOLLOW_LINKS)) {
            return null;
        }
        try {
            Path real = candidate.toRealPath();
            if (!real.startsWith(workspace.toRealPath())) {
                return null;
            }
            if (Files.size(real) > MAX_TEXT_FILE_BYTES) {
                return null;
            }
            return real;
        } catch (IOException ex) {
            return null;
        }
    }

    private FileBuffer loadBuffer(Path file, String relPath) {
        try {
            byte[] bytes = Files.readAllBytes(file);
            String raw = new String(bytes, StandardCharsets.UTF_8);
            String newline = raw.contains("\r\n") ? "\r\n" : "\n";
            boolean trailingNewline = raw.endsWith("\n");
            String[] split = raw.split("\\r?\\n", -1);
            List<String> lines = new ArrayList<>(List.of(split));
            if (trailingNewline && !lines.isEmpty() && lines.get(lines.size() - 1).isEmpty()) {
                lines.remove(lines.size() - 1);
            }
            return new FileBuffer(file, relPath, newline, trailingNewline, new ArrayList<>(lines), new ArrayList<>(lines));
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to read file " + relPath, ex);
        }
    }

    private void writeBuffer(FileBuffer buf) {
        String joined = String.join(buf.newline, buf.workingLines);
        if (buf.trailingNewline) {
            joined += buf.newline;
        }
        try {
            Files.writeString(buf.path, joined, StandardCharsets.UTF_8);
        } catch (IOException ex) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "Failed to write patched file: " + buf.relPath);
        }
    }

    private boolean hasSupportedExtension(String relPath) {
        String ext = extensionOf(relPath);
        return COMMENTABLE_EXTS.contains(ext);
    }

    private String extensionOf(String relPath) {
        int slash = relPath.lastIndexOf('/');
        String name = (slash >= 0 ? relPath.substring(slash + 1) : relPath).toLowerCase(Locale.ROOT);
        if (name.equals(".env") || name.endsWith(".env")) return ".env";
        int dot = name.lastIndexOf('.');
        return dot >= 0 ? name.substring(dot) : "";
    }

    private String leadingWhitespace(String line) {
        int i = 0;
        while (i < line.length() && (line.charAt(i) == ' ' || line.charAt(i) == '\t')) {
            i++;
        }
        return line.substring(0, i);
    }

    private String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(input.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception ex) {
            return "unavailable";
        }
    }

    private record RuleClassification(String tier, String cwe, String suggestedEnvVar, String explanation) {}

    private record SinglePatchOutcome(
            boolean applied,
            boolean blocked,
            String commentLine,
            String replacementLine,
            String reason,
            boolean secretRedacted,
            String redactedBeforeDisplay,
            String suggestedEnvVar
    ) {
        static SinglePatchOutcome apply(String comment, String replacement, String reason,
                                        boolean redacted, String redactedBefore, String envVar) {
            return new SinglePatchOutcome(true, false, comment, replacement, reason, redacted, redactedBefore, envVar);
        }
        static SinglePatchOutcome block(String envVar, String reason) {
            return new SinglePatchOutcome(false, true, null, null, reason, false, null, envVar);
        }
        static SinglePatchOutcome skip(String reason) {
            return new SinglePatchOutcome(false, false, null, null, reason, false, null, null);
        }
        List<Integer> redactedOriginalLines(int idx) {
            return secretRedacted ? List.of(idx) : List.of();
        }
    }

    private static final class FileBuffer {
        final Path path;
        final String relPath;
        final String newline;
        final boolean trailingNewline;
        final List<String> originalLines;
        final List<String> workingLines;
        final Set<Integer> redactedLineIndices = new LinkedHashSet<>();
        boolean modified = false;

        FileBuffer(Path path, String relPath, String newline, boolean trailingNewline,
                   List<String> originalLines, List<String> workingLines) {
            this.path = path;
            this.relPath = relPath;
            this.newline = newline;
            this.trailingNewline = trailingNewline;
            this.originalLines = originalLines;
            this.workingLines = workingLines;
        }
    }
}
