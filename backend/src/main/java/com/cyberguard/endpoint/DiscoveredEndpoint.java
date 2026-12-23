package com.cyberguard.endpoint;

import java.util.List;

public record DiscoveredEndpoint(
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
        Integer lineNumber
) {
}
