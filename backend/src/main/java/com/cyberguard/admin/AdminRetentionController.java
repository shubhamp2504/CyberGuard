package com.cyberguard.admin;

import com.cyberguard.audit.AuditEventRepository;
import com.cyberguard.audit.AuditService;
import com.cyberguard.auth.AuthService;
import com.cyberguard.common.ApiException;
import com.cyberguard.user.UserAccount;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

@RestController
@RequestMapping("/api/v1/admin/retention")
public class AdminRetentionController {

    private final AuditEventRepository auditEventRepository;
    private final AuditService auditService;
    private final AuthService authService;
    private final int defaultAuditDays;

    public AdminRetentionController(AuditEventRepository auditEventRepository,
                                    AuditService auditService,
                                    AuthService authService,
                                    @Value("${cyberguard.retention.audit-days:180}") int defaultAuditDays) {
        this.auditEventRepository = auditEventRepository;
        this.auditService = auditService;
        this.authService = authService;
        this.defaultAuditDays = defaultAuditDays;
    }

    @PostMapping("/purge")
    @PreAuthorize("hasRole('ADMIN')")
    @Transactional
    public RetentionPurgeResponse purgeOldAuditEvents(
            @RequestParam(required = false) Integer olderThanDays,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        int days = olderThanDays != null ? olderThanDays : defaultAuditDays;
        if (days < 30) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "Minimum audit retention window is 30 days to preserve incident forensics.");
        }
        Instant cutoff = Instant.now().minus(days, ChronoUnit.DAYS);
        long deleted = auditEventRepository.deleteByCreatedAtBefore(cutoff);

        UserAccount actor = authService.getCurrentUser(authentication);
        auditService.record(actor, "RETENTION_PURGE_EXECUTED", "AUDIT_EVENT", null,
                "SUCCESS", "Purged " + deleted + " audit events older than " + days + " days",
                httpRequest.getRemoteAddr());
        return new RetentionPurgeResponse(days, cutoff, deleted);
    }

    public record RetentionPurgeResponse(int retentionDays, Instant cutoff, long deletedAuditEvents) {
    }
}
