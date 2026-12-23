package com.cyberguard.endpoint;

import java.util.List;

public record EndpointImportResult(
        EndpointSourceKind sourceKind,
        int discoveredCount,
        int upsertedCount,
        int anonOrMissingAuthCount,
        int bolaReviewCount,
        List<String> notes
) {
}
