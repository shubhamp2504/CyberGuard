package com.cyberguard.remediation;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

public record CommentRequest(
        @NotBlank(message = "Comment body is required")
        @Size(max = 2000)
        String body
) {
}
