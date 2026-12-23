package com.cyberguard.endpoint;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record OpenApiImportRequest(
        @NotBlank(message = "OpenAPI 3.x JSON or YAML content is required")
        @Size(max = 5_000_000, message = "OpenAPI document exceeds 5 MB limit")
        String content,

        String sourceLabel
) {
}
