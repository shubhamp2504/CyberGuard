package com.cyberguard.dashboard;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record DashboardSummaryResponse(
        long totalProjects,
        long totalAssets,
        long authorisedAssets,
        long completedScans,
        long totalFindings,
        long openFindings,
        long fixedFindings,
        long dismissedFindings,
        long totalEndpoints,
        long declaredAuthEndpoints,
        long anonEndpoints,
        long missingAuthEndpoints,
        long bolaReviewEndpoints,
        long hdivExemptionEndpoints,
        String scopeLabel,
        List<String> phaseStatusNotes,
        List<SeverityMetric> findingsBySeverity,
        List<StatusMetric> findingsByStatus,
        List<CategoryMetric> findingsByCategory,
        List<PriorityFindingItem> priorityFindings,
        List<RecentScanItem> recentScans,
        List<AttackVectorItem> attackVectors,
        long overdueSlaFindings,
        Double avgMttrDays,
        List<TrendPoint> trend30Days
) {
    public record TrendPoint(String date, long detected, long fixed) {}

    public record AttackVectorItem(
            String id,
            String name,
            String description,
            String status,
            long findingCount,
            long endpointCount,
            String linkTo
    ) {}
    public record SeverityMetric(String severity, long count) {}
    public record StatusMetric(String status, long count) {}
    public record CategoryMetric(String category, long count) {}

    public record PriorityFindingItem(
            UUID id,
            String title,
            String ruleId,
            String category,
            String severity,
            String status,
            String projectName,
            String assetName,
            String filePath,
            Integer lineNumber,
            Instant lastSeenAt
    ) {}

    public record RecentScanItem(
            UUID id,
            String projectName,
            String assetName,
            String scanProfile,
            String status,
            int totalFindings,
            int criticalCount,
            int highCount,
            Instant createdAt,
            Instant finishedAt
    ) {}
}
