package com.cyberguard.finding;

import jakarta.validation.constraints.NotNull;

public record UpdateFindingRequest(
        @NotNull(message = "Finding status is required")
        FindingStatus status
) {
}
