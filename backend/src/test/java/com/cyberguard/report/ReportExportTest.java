package com.cyberguard.report;

import com.cyberguard.finding.FindingConfidence;
import com.cyberguard.finding.FindingSeverity;
import com.cyberguard.finding.FindingStatus;
import com.cyberguard.scan.ScanStatus;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class ReportExportTest {

    @Test
    void neutralizesCsvFormulaInjectionCharacters() {
        assertThat(ReportService.csvCell("=CMD|' /C calc'!A0")).isEqualTo("\"'=CMD|' /C calc'!A0\"");
        assertThat(ReportService.csvCell("+1+1")).isEqualTo("\"'+1+1\"");
        assertThat(ReportService.csvCell("@SUM(A1)")).isEqualTo("\"'@SUM(A1)\"");
        assertThat(ReportService.csvCell("safe \"value\"")).isEqualTo("\"safe \"\"value\"\"\"");
    }

    @Test
    void rendersRealPdfStartingWithPdfMagicBytes() {
        ScanReportResponse report = new ScanReportResponse(
                UUID.randomUUID(), "Unified Portal", "employer", "MODULE",
                "unified-portal/employer", "SOURCE_BASELINE", ScanStatus.PARTIAL,
                Instant.now(), Instant.now(), Instant.now(),
                1, 1, 0, 0, 0, 0,
                null,
                List.of(),
                List.of("Mapping aids only, not formal certification."),
                List.of(new ScanReportResponse.ReportFindingItem(
                        UUID.randomUUID(), "CYBERGUARD_BUILTIN", "CG-SECRET-TOKEN",
                        "Potential hardcoded token", "SECRETS",
                        FindingSeverity.CRITICAL, FindingConfidence.HIGH, FindingStatus.OPEN,
                        "sonar-project.properties", 4, "sqp_...[REDACTED]",
                        "Rotate immediately.", List.of("CWE-798", "OWASP A02:2021")
                ))
        );

        byte[] pdf = ReportService.renderPdf(report);
        assertThat(pdf.length).isGreaterThan(500);
        assertThat(new String(pdf, 0, 5, StandardCharsets.US_ASCII)).isEqualTo("%PDF-");

        String csv = new String(ReportService.renderCsv(report), StandardCharsets.UTF_8);
        assertThat(csv).contains("CWE-798 | OWASP A02:2021").contains("[REDACTED]");
    }
}
