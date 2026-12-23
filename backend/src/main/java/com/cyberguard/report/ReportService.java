package com.cyberguard.report;

import com.cyberguard.audit.AuditService;
import com.cyberguard.common.ApiException;
import com.cyberguard.finding.Finding;
import com.cyberguard.finding.FindingRepository;
import com.cyberguard.scan.ScanExecutionRepository;
import com.cyberguard.scan.ScanExecutionResponse;
import com.cyberguard.scan.ScanJob;
import com.cyberguard.scan.ScanJobRepository;
import com.cyberguard.scan.ScanStatus;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.UserAccount;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
public class ReportService {

    private static final List<ScanStatus> REPORTABLE_PREV_STATUSES =
            List.of(ScanStatus.COMPLETED, ScanStatus.PARTIAL);

    private final ScanJobRepository scanJobRepository;
    private final ScanExecutionRepository executionRepository;
    private final FindingRepository findingRepository;
    private final AuditService auditService;

    public ReportService(ScanJobRepository scanJobRepository,
                         ScanExecutionRepository executionRepository,
                         FindingRepository findingRepository,
                         AuditService auditService) {
        this.scanJobRepository = scanJobRepository;
        this.executionRepository = executionRepository;
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public ScanReportResponse buildReport(UUID scanId, UserAccount actor) {
        ScanJob job = scanJobRepository.findByIdWithDetails(scanId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Scan job not found."));
        ensureCanRead(job, actor);

        List<ScanExecutionResponse> executions = executionRepository.findByScanJobIdOrderByCreatedAtAsc(scanId)
                .stream().map(ScanExecutionResponse::from).toList();

        List<Finding> scanFindings = findingRepository.findByScanJobId(scanId).stream()
                .sorted(Comparator.comparing(Finding::getSeverity).thenComparing(Finding::getTitle))
                .toList();

        ScanReportResponse.RescanDiff diff = computeRescanDiff(job, scanFindings);

        List<String> limitations = new ArrayList<>();
        limitations.add("Automated checks do not prove exploitability or replace manual penetration testing / code review.");
        limitations.add("Compliance tags (CWE / OWASP / Audit) are review mapping aids only — not formal certification.");
        limitations.add("CVSS scores are not fabricated; severity reflects transparent rule/scanner classification.");
        boolean anySkipped = executions.stream().anyMatch(e -> e.status().name().equals("SKIPPED"));
        if (anySkipped) {
            limitations.add("One or more external scanner engines were SKIPPED (Docker image unavailable locally).");
        }

        List<ScanReportResponse.ReportFindingItem> items = scanFindings.stream()
                .map(f -> new ScanReportResponse.ReportFindingItem(
                        f.getId(),
                        f.getToolName(),
                        f.getRuleId(),
                        f.getTitle(),
                        f.getCategory(),
                        f.getSeverity(),
                        f.getConfidence(),
                        f.getStatus(),
                        f.getFilePath(),
                        f.getLineNumber(),
                        f.getRedactedEvidence(),
                        f.getRemediation(),
                        ComplianceTagMapper.tagsFor(f)
                ))
                .toList();

        return new ScanReportResponse(
                job.getId(),
                job.getProject().getName(),
                job.getAsset().getName(),
                job.getAsset().getAssetType().name(),
                job.getAsset().getCanonicalTarget(),
                job.getScanProfile(),
                job.getStatus(),
                Instant.now(),
                job.getStartedAt(),
                job.getFinishedAt(),
                job.getTotalFindings(),
                job.getCriticalCount(),
                job.getHighCount(),
                job.getMediumCount(),
                job.getLowCount(),
                job.getInfoCount(),
                diff,
                executions,
                limitations,
                items
        );
    }

    @Transactional
    public byte[] exportCsv(UUID scanId, UserAccount actor, String ipAddress) {
        ScanReportResponse report = buildReport(scanId, actor);
        auditService.record(actor, "REPORT_EXPORTED", "SCAN_JOB", scanId.toString(),
                "SUCCESS", "Exported CSV report (" + report.findings().size() + " findings)", ipAddress);
        return renderCsv(report);
    }

    @Transactional
    public byte[] exportPdf(UUID scanId, UserAccount actor, String ipAddress) {
        ScanReportResponse report = buildReport(scanId, actor);
        auditService.record(actor, "REPORT_EXPORTED", "SCAN_JOB", scanId.toString(),
                "SUCCESS", "Exported PDF report (" + report.findings().size() + " findings)", ipAddress);
        return renderPdf(report);
    }

    public static byte[] renderCsv(ScanReportResponse report) {
        StringBuilder sb = new StringBuilder();
        sb.append("Severity,Confidence,Status,Tool,RuleID,Category,Title,File,Line,ComplianceTags,RedactedEvidence,Remediation\n");
        for (ScanReportResponse.ReportFindingItem f : report.findings()) {
            sb.append(csvCell(f.severity().name())).append(',')
                    .append(csvCell(f.confidence().name())).append(',')
                    .append(csvCell(f.status().name())).append(',')
                    .append(csvCell(f.toolName())).append(',')
                    .append(csvCell(f.ruleId())).append(',')
                    .append(csvCell(f.category())).append(',')
                    .append(csvCell(f.title())).append(',')
                    .append(csvCell(f.filePath())).append(',')
                    .append(csvCell(f.lineNumber() != null ? f.lineNumber().toString() : "")).append(',')
                    .append(csvCell(String.join(" | ", f.complianceTags()))).append(',')
                    .append(csvCell(f.redactedEvidence())).append(',')
                    .append(csvCell(f.remediation()))
                    .append('\n');
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Neutralizes spreadsheet formula injection (CWE-1236) and applies RFC-4180 quoting.
     */
    public static String csvCell(String raw) {
        if (raw == null) return "\"\"";
        String cleaned = raw.replace('\r', ' ').replace('\n', ' ');
        if (!cleaned.isEmpty()) {
            char first = cleaned.charAt(0);
            if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t') {
                cleaned = "'" + cleaned;
            }
        }
        return "\"" + cleaned.replace("\"", "\"\"") + "\"";
    }

    public static byte[] renderPdf(ScanReportResponse report) {
        try (PDDocument doc = new PDDocument(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            PDType1Font bold = new PDType1Font(Standard14Fonts.FontName.HELVETICA_BOLD);
            PDType1Font regular = new PDType1Font(Standard14Fonts.FontName.HELVETICA);

            PdfCursor cursor = new PdfCursor(doc, regular, bold);
            cursor.writeLine("CyberGuard Security Assessment Report", bold, 16, 22);
            cursor.writeLine("Project: " + report.projectName() + " | Asset: " + report.assetName()
                    + " (" + report.assetType() + ")", regular, 10, 14);
            cursor.writeLine("Scope: " + report.targetScope(), regular, 9, 13);
            cursor.writeLine("Profile: " + report.scanProfile() + " | Status: " + report.scanStatus()
                    + " | Generated: " + report.generatedAt(), regular, 9, 16);

            cursor.writeLine("Severity Summary", bold, 12, 16);
            cursor.writeLine(String.format("Total: %d   Critical: %d   High: %d   Medium: %d   Low: %d   Info: %d",
                    report.totalFindings(), report.criticalCount(), report.highCount(),
                    report.mediumCount(), report.lowCount(), report.infoCount()), regular, 10, 16);

            if (report.rescanDiff() != null) {
                ScanReportResponse.RescanDiff d = report.rescanDiff();
                cursor.writeLine("Rescan Comparison (vs " + d.previousScanId() + "): New="
                        + d.newFindingsCount() + ", Persisting=" + d.persistingFindingsCount()
                        + ", Resolved=" + d.resolvedSincePreviousCount(), regular, 9, 15);
            }

            cursor.writeLine("Tool Executions", bold, 12, 16);
            for (ScanExecutionResponse ex : report.toolExecutions()) {
                cursor.writeLine("- " + ex.toolName() + " (" + ex.toolVersion() + "): "
                        + ex.status() + ", findings=" + ex.findingsCount() + " - " + ex.message(), regular, 8.5f, 12);
            }
            cursor.gap(8);

            cursor.writeLine("Limitations & Disclaimers", bold, 12, 16);
            for (String lim : report.limitations()) {
                cursor.writeWrapped("- " + lim, regular, 8.5f, 11, 95);
            }
            cursor.gap(10);

            cursor.writeLine("Findings (" + report.findings().size() + ")", bold, 12, 16);
            for (ScanReportResponse.ReportFindingItem f : report.findings()) {
                cursor.writeWrapped("[" + f.severity() + "] " + f.title() + " (" + f.toolName()
                        + " / " + f.ruleId() + ")", bold, 9.5f, 13, 92);
                cursor.writeWrapped("  Location: " + (f.filePath() != null ? f.filePath() : "n/a")
                        + (f.lineNumber() != null ? ":" + f.lineNumber() : "")
                        + " | Status: " + f.status() + " | Tags: " + String.join(", ", f.complianceTags()),
                        regular, 8, 11, 100);
                if (f.redactedEvidence() != null && !f.redactedEvidence().isBlank()) {
                    cursor.writeWrapped("  Evidence: " + f.redactedEvidence(), regular, 8, 11, 100);
                }
                if (f.remediation() != null && !f.remediation().isBlank()) {
                    cursor.writeWrapped("  Remediation: " + f.remediation(), regular, 8, 11, 100);
                }
                cursor.gap(6);
            }

            cursor.close();
            doc.save(out);
            return out.toByteArray();
        } catch (IOException ex) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "Failed to generate PDF report.");
        }
    }

    private ScanReportResponse.RescanDiff computeRescanDiff(ScanJob current, List<Finding> currentFindings) {
        List<ScanJob> history = scanJobRepository.findByAssetIdAndStatusInOrderByCreatedAtDesc(
                current.getAsset().getId(), REPORTABLE_PREV_STATUSES);
        ScanJob previous = history.stream()
                .filter(s -> !s.getId().equals(current.getId()) && s.getCreatedAt().isBefore(current.getCreatedAt()))
                .findFirst()
                .orElse(null);
        if (previous == null) {
            return null;
        }
        Set<String> currentFps = currentFindings.stream().map(Finding::getFingerprint).collect(Collectors.toSet());
        List<Finding> assetFindings = findingRepository.findByAssetId(current.getAsset().getId());
        int newCount = 0;
        int persistingCount = 0;
        for (Finding f : currentFindings) {
            if (f.getFirstSeenAt().isBefore(current.getCreatedAt())) {
                persistingCount++;
            } else {
                newCount++;
            }
        }
        long resolved = assetFindings.stream()
                .filter(f -> !currentFps.contains(f.getFingerprint()))
                .filter(f -> f.getLastSeenAt().isBefore(current.getCreatedAt()))
                .count();
        return new ScanReportResponse.RescanDiff(
                previous.getId(), previous.getCreatedAt(), newCount, persistingCount, (int) resolved);
    }

    private void ensureCanRead(ScanJob job, UserAccount actor) {
        if (actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST)
                || job.getProject().getOwner().getId().equals(actor.getId())) {
            return;
        }
        throw new ApiException(HttpStatus.FORBIDDEN, "You do not have access to this report.");
    }

    private static String pdfSafe(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 32 && c <= 126) {
                sb.append(c);
            } else if (c == '\n' || c == '\r' || c == '\t') {
                sb.append(' ');
            } else {
                sb.append('?');
            }
        }
        return sb.toString();
    }

    private static class PdfCursor {
        private final PDDocument doc;
        private PDPageContentStream cs;
        private float y;
        private static final float MARGIN = 44f;
        private static final float TOP = PDRectangle.LETTER.getHeight() - MARGIN;
        private static final float BOTTOM = MARGIN + 10f;

        PdfCursor(PDDocument doc, PDType1Font regular, PDType1Font bold) throws IOException {
            this.doc = doc;
            newPage();
        }

        private void newPage() throws IOException {
            if (cs != null) cs.close();
            PDPage page = new PDPage(PDRectangle.LETTER);
            doc.addPage(page);
            cs = new PDPageContentStream(doc, page);
            y = TOP;
        }

        void gap(float pts) {
            y -= pts;
        }

        void writeLine(String text, PDType1Font font, float size, float lineHeight) throws IOException {
            if (y < BOTTOM) newPage();
            cs.beginText();
            cs.setFont(font, size);
            cs.newLineAtOffset(MARGIN, y);
            cs.showText(pdfSafe(text));
            cs.endText();
            y -= lineHeight;
        }

        void writeWrapped(String text, PDType1Font font, float size, float lineHeight, int maxChars) throws IOException {
            String safe = pdfSafe(text);
            int idx = 0;
            while (idx < safe.length()) {
                int end = Math.min(idx + maxChars, safe.length());
                if (end < safe.length()) {
                    int space = safe.lastIndexOf(' ', end);
                    if (space > idx) end = space;
                }
                writeLine(safe.substring(idx, end).trim(), font, size, lineHeight);
                idx = end;
                while (idx < safe.length() && safe.charAt(idx) == ' ') idx++;
            }
        }

        void close() throws IOException {
            if (cs != null) cs.close();
        }
    }
}
