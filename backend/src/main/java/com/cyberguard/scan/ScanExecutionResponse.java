package com.cyberguard.scan;

import java.time.Instant;
import java.util.UUID;

public record ScanExecutionResponse(
        UUID id,
        String toolName,
        String toolVersion,
        ExecutionStatus status,
        int findingsCount,
        String message,
        long durationMs,
        Instant finishedAt
) {
    public static ScanExecutionResponse from(ScanExecution e) {
        return new ScanExecutionResponse(
                e.getId(),
                e.getToolName(),
                e.getToolVersion(),
                e.getStatus(),
                e.getFindingsCount(),
                e.getMessage(),
                e.getDurationMs(),
                e.getFinishedAt()
        );
    }
}
