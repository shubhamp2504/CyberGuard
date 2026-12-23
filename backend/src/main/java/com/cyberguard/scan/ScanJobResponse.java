package com.cyberguard.scan;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

public record ScanJobResponse(
        UUID id,
        UUID projectId,
        String projectName,
        UUID assetId,
        String assetName,
        String requestedByEmail,
        String scanProfile,
        ScanStatus status,
        List<String> requestedMethods,
        String sourceKind,
        String sourceLabel,
        int totalFindings,
        int criticalCount,
        int highCount,
        int mediumCount,
        int lowCount,
        int infoCount,
        String summary,
        String errorMessage,
        Instant createdAt,
        Instant startedAt,
        Instant finishedAt,
        List<ScanExecutionResponse> executions
) {
    public static ScanJobResponse from(ScanJob s, List<ScanExecutionResponse> executions) {
        List<String> methods = Arrays.stream(s.getRequestedMethods().split(","))
                .map(String::trim)
                .filter(str -> !str.isEmpty())
                .toList();
        return new ScanJobResponse(
                s.getId(),
                s.getProject().getId(),
                s.getProject().getName(),
                s.getAsset().getId(),
                s.getAsset().getName(),
                s.getRequestedBy().getEmail(),
                s.getScanProfile(),
                s.getStatus(),
                methods,
                s.getSourceKind(),
                s.getSourceLabel(),
                s.getTotalFindings(),
                s.getCriticalCount(),
                s.getHighCount(),
                s.getMediumCount(),
                s.getLowCount(),
                s.getInfoCount(),
                s.getSummary(),
                s.getErrorMessage(),
                s.getCreatedAt(),
                s.getStartedAt(),
                s.getFinishedAt(),
                executions
        );
    }
}
