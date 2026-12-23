package com.cyberguard.audit;

import com.cyberguard.user.UserAccount;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditService {

    private final AuditEventRepository auditEventRepository;

    public AuditService(AuditEventRepository auditEventRepository) {
        this.auditEventRepository = auditEventRepository;
    }

    @Transactional
    public void record(UserAccount actor, String action, String resourceType, String resourceId,
                       String outcome, String details, String ipAddress) {
        String safeDetails = truncate(details, 1950);
        String safeIp = truncate(ipAddress, 64);
        AuditEvent event = new AuditEvent(
                actor != null ? actor.getId() : null,
                actor != null ? actor.getEmail() : null,
                action,
                resourceType,
                resourceId,
                outcome,
                safeDetails,
                safeIp
        );
        auditEventRepository.save(event);
    }

    @Transactional
    public void recordAnonymous(String email, String action, String resourceType, String resourceId,
                                String outcome, String details, String ipAddress) {
        String safeDetails = truncate(details, 1950);
        String safeIp = truncate(ipAddress, 64);
        AuditEvent event = new AuditEvent(
                null,
                truncate(email, 255),
                action,
                resourceType,
                resourceId,
                outcome,
                safeDetails,
                safeIp
        );
        auditEventRepository.save(event);
    }

    private String truncate(String value, int maxLen) {
        if (value == null) {
            return null;
        }
        return value.length() <= maxLen ? value : value.substring(0, maxLen);
    }
}
