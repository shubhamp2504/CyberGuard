package com.cyberguard.finding;

import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.List;
import java.util.UUID;

public record BulkFindingStatusRequest(
        @NotEmpty @Size(max = 200) List<UUID> findingIds,
        @NotNull FindingStatus status
) {}
