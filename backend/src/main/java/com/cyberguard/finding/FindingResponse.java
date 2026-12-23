package com.cyberguard.finding;

import java.time.Instant;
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
        Instant updatedAt
) {
    public static FindingResponse from(Finding f) {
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
                f.getUpdatedAt()
        );
    }
}
