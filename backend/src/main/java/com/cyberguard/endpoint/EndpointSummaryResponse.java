package com.cyberguard.endpoint;

public record EndpointSummaryResponse(
        long totalEndpoints,
        long openApiCount,
        long springMvcCount,
        long missingAuthCount,
        long anonOrPublicCount,
        long bolaReviewCount
) {
}
