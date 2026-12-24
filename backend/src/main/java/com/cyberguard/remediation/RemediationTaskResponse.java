package com.cyberguard.remediation;

import com.cyberguard.finding.Finding;
import com.cyberguard.finding.FindingSeverity;
import com.cyberguard.finding.FindingStatus;

import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

public record RemediationTaskResponse(
        UUID id,
        UUID findingId,
        String findingTitle,
        String ruleId,
        String filePath,
        Integer lineNumber,
        FindingSeverity findingSeverity,
        FindingStatus findingStatus,
        String projectName,
        String assetName,
        String assigneeEmail,
        RemediationPriority priority,
        LocalDate dueDate,
        String notes,
        String updatedByEmail,
        Instant updatedAt
) {
    public static RemediationTaskResponse from(RemediationTask t) {
        Finding f = t.getFinding();
        return new RemediationTaskResponse(
                t.getId(),
                f.getId(),
                f.getTitle(),
                f.getRuleId(),
                f.getFilePath(),
                f.getLineNumber(),
                f.getSeverity(),
                f.getStatus(),
                f.getProject().getName(),
                f.getAsset().getName(),
                t.getAssigneeEmail(),
                t.getPriority(),
                t.getDueDate(),
                t.getNotes(),
                t.getUpdatedBy().getEmail(),
                t.getUpdatedAt()
        );
    }
}
