package com.cyberguard.autopatch;

import java.util.List;
import java.util.UUID;

public record PatchPreviewResponse(
        int totalSelected,
        int applicableCount,
        int blockedCount,
        int skippedCount,
        boolean containsRedactedSecrets,
        String patchSha256,
        String combinedUnifiedDiff,
        List<PatchItemResult> items
) {
    public record PatchItemResult(
            UUID findingId,
            String ruleId,
            String severity,
            String tier,         // AUTO_SAFE | REVIEW_REQUIRED | OPT_IN_SECRET | BLOCKED
            String outcome,      // WILL_APPLY | BLOCKED | SKIPPED
            String filePath,
            Integer lineNumber,
            String suggestedEnvVar,
            String commentAdded,
            String reason,
            String unifiedDiff,
            boolean secretRedacted
    ) {}
}
