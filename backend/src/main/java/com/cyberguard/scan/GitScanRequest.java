package com.cyberguard.scan;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.util.List;

public record GitScanRequest(
        @NotBlank @Size(max = 500) String repoUrl,
        @NotBlank @Size(max = 128) String branch,
        List<String> methods,
        @Size(max = 128) String idempotencyKey,
        Boolean scanGitHistory
) {}
