package com.cyberguard.scanner;

import com.cyberguard.finding.FindingConfidence;
import com.cyberguard.finding.FindingSeverity;

public record NormalizedFinding(
        String toolName,
        String ruleId,
        String title,
        String description,
        String category,
        FindingSeverity severity,
        FindingConfidence confidence,
        String filePath,
        Integer lineNumber,
        String redactedEvidence,
        String impact,
        String remediation,
        String referenceUrl
) {
}
