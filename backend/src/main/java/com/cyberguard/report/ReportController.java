package com.cyberguard.report;

import com.cyberguard.auth.AuthService;
import com.cyberguard.user.UserAccount;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1/reports")
public class ReportController {

    private final ReportService reportService;
    private final AuthService authService;

    public ReportController(ReportService reportService, AuthService authService) {
        this.reportService = reportService;
        this.authService = authService;
    }

    @GetMapping("/{scanId}")
    public ScanReportResponse jsonReport(@PathVariable UUID scanId, Authentication authentication) {
        return reportService.buildReport(scanId, authService.getCurrentUser(authentication));
    }

    @GetMapping("/{scanId}/export/csv")
    public ResponseEntity<byte[]> exportCsv(@PathVariable UUID scanId,
                                            Authentication authentication,
                                            HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        byte[] csv = reportService.exportCsv(scanId, actor, httpRequest.getRemoteAddr());
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"cyberguard-report-" + scanId + ".csv\"")
                .contentType(MediaType.parseMediaType("text/csv; charset=UTF-8"))
                .body(csv);
    }

    @GetMapping("/{scanId}/export/pdf")
    public ResponseEntity<byte[]> exportPdf(@PathVariable UUID scanId,
                                            Authentication authentication,
                                            HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        byte[] pdf = reportService.exportPdf(scanId, actor, httpRequest.getRemoteAddr());
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"cyberguard-report-" + scanId + ".pdf\"")
                .contentType(MediaType.APPLICATION_PDF)
                .body(pdf);
    }
}
