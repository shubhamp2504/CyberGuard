package com.cyberguard.remediation;

import java.time.Instant;
import java.util.UUID;

public record CommentResponse(
        UUID id,
        UUID findingId,
        String authorName,
        String authorEmail,
        String body,
        Instant createdAt
) {
    public static CommentResponse from(FindingComment c) {
        return new CommentResponse(
                c.getId(),
                c.getFinding().getId(),
                c.getAuthor().getFullName(),
                c.getAuthor().getEmail(),
                c.getBody(),
                c.getCreatedAt()
        );
    }
}
