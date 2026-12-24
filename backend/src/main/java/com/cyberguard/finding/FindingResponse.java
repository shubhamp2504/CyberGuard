package com.cyberguard.finding;

import com.cyberguard.remediation.RemediationTask;
import com.cyberguard.threat.ThreatAdvisory;

import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

public record FindingResponse(
        UUID id,
        UUID projectId,
        String projectName,
        UUID assetId,
        String assetName,
        UUID scanJobId,
        String toolName,
        String ruleId,
        String title,
        String description,
        String category,
        FindingSeverity severity,
        FindingConfidence confidence,
        FindingStatus status,
        String filePath,
        Integer lineNumber,
        String redactedEvidence,
        String impact,
        String remediation,
        String referenceUrl,
        Instant firstSeenAt,
        Instant lastSeenAt,
        Instant updatedAt,
        FindingGuidanceCatalog.FindingGuidance guidance,
        String assigneeEmail,
        String assignedPriority,
        LocalDate assignedDueDate,
        boolean kevMatched,
        String kevCveId,
        boolean kevRansomwareUse,
        LocalDate kevDueDate
) {
    public static FindingResponse from(Finding f) {
        return from(f, null, null);
    }

    public static FindingResponse from(Finding f, RemediationTask task) {
        return from(f, task, null);
    }

    public static FindingResponse from(Finding f, RemediationTask task, ThreatAdvisory kev) {
        return new FindingResponse(
                f.getId(),
                f.getProject().getId(),
                f.getProject().getName(),
                f.getAsset().getId(),
                f.getAsset().getName(),
                f.getScanJob().getId(),
                f.getToolName(),
                f.getRuleId(),
                f.getTitle(),
                f.getDescription(),
                f.getCategory(),
                f.getSeverity(),
                f.getConfidence(),
                f.getStatus(),
                f.getFilePath(),
                f.getLineNumber(),
                f.getRedactedEvidence(),
                f.getImpact(),
                f.getRemediation(),
                f.getReferenceUrl(),
                f.getFirstSeenAt(),
                f.getLastSeenAt(),
                f.getUpdatedAt(),
                FindingGuidanceCatalog.resolve(f),
                task != null ? task.getAssigneeEmail() : null,
                task != null && task.getPriority() != null ? task.getPriority().name() : null,
                task != null ? task.getDueDate() : null,
                kev != null,
                kev != null ? kev.getCveId() : null,
                kev != null && kev.isKnownRansomwareUse(),
                kev != null ? kev.getDueDate() : null
        );
    }
}
