package com.cyberguard.endpoint;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

public record EndpointResponse(
        UUID id,
        UUID projectId,
        String projectName,
        UUID assetId,
        String assetName,
        EndpointSourceKind sourceKind,
        String httpMethod,
        String path,
        String controllerClass,
        String handlerMethod,
        String responseMode,
        EndpointAuthStatus authStatus,
        String securityDetails,
        List<String> reviewFlags,
        String filePath,
        Integer lineNumber,
        Instant updatedAt
) {
    public static EndpointResponse from(EndpointEntry e) {
        List<String> flags = (e.getReviewFlags() == null || e.getReviewFlags().isBlank())
                ? List.of()
                : Arrays.stream(e.getReviewFlags().split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
        return new EndpointResponse(
                e.getId(),
                e.getProject().getId(),
                e.getProject().getName(),
                e.getAsset().getId(),
                e.getAsset().getName(),
                e.getSourceKind(),
                e.getHttpMethod(),
                e.getPath(),
                e.getControllerClass(),
                e.getHandlerMethod(),
                e.getResponseMode(),
                e.getAuthStatus(),
                e.getSecurityDetails(),
                flags,
                e.getFilePath(),
                e.getLineNumber(),
                e.getUpdatedAt()
        );
    }
}
