package com.cyberguard.project;

import java.time.Instant;
import java.util.UUID;

public record ProjectResponse(
        UUID id,
        String name,
        String description,
        UUID ownerId,
        String ownerName,
        String ownerEmail,
        String repositoryReference,
        EnvironmentType environmentType,
        boolean archived,
        Instant createdAt,
        Instant updatedAt
) {
    public static ProjectResponse from(Project project) {
        return new ProjectResponse(
                project.getId(),
                project.getName(),
                project.getDescription(),
                project.getOwner().getId(),
                project.getOwner().getFullName(),
                project.getOwner().getEmail(),
                project.getRepositoryReference(),
                project.getEnvironmentType(),
                project.isArchived(),
                project.getCreatedAt(),
                project.getUpdatedAt()
        );
    }
}
