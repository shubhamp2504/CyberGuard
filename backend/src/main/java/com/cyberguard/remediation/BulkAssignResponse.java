package com.cyberguard.remediation;

public record BulkAssignResponse(
        int updatedCount,
        String assigneeEmail,
        RemediationPriority priority
) {}
