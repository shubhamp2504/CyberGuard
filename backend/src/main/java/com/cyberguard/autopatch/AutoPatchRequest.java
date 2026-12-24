package com.cyberguard.autopatch;

import java.util.List;
import java.util.Map;
import java.util.UUID;

public record AutoPatchRequest(
        List<UUID> findingIds,
        boolean confirmSecretExternalization,
        Map<UUID, String> secretEnvVarNames,
        boolean markInProgress
) {
    public AutoPatchRequest {
        findingIds = findingIds == null ? List.of() : findingIds;
        secretEnvVarNames = secretEnvVarNames == null ? Map.of() : secretEnvVarNames;
    }
}
