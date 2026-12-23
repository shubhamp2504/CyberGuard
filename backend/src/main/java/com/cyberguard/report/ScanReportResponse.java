package com.cyberguard.report;

import com.cyberguard.finding.FindingConfidence;
import com.cyberguard.finding.FindingSeverity;
import com.cyberguard.finding.FindingStatus;
import com.cyberguard.scan.ScanExecutionResponse;
import com.cyberguard.scan.ScanStatus;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record ScanReportResponse(
        UUID scanId,
        String projectName,
        String assetName,
        String assetType,
        String targetScope,
        String scanProfile,
        ScanStatus scanStatus,
        Instant generatedAt,
        Instant scanStartedAt,
        Instant scanFinishedAt,
        int totalFindings,
        int criticalCount,
        int highCount,
        int mediumCount,
        int lowCount,
        int infoCount,
        RescanDiff rescanDiff,
        List<ScanExecutionResponse> toolExecutions,
        List<String> limitations,
        List<ReportFindingItem> findings
) {
    public record RescanDiff(
            UUID previousScanId,
            Instant previousScanDate,
            int newFindingsCount,
            int persistingFindingsCount,
            int resolvedSincePreviousCount
    ) {
    }

    public record ReportFindingItem(
            UUID id,
            String toolName,
            String ruleId,
            String title,
            String category,
            FindingSeverity severity,
            FindingConfidence confidence,
            FindingStatus status,
            String filePath,
            Integer lineNumber,
            String redactedEvidence,
            String remediation,
            List<String> complianceTags
    ) {
    }
}
