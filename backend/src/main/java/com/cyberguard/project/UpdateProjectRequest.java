package com.cyberguard.project;

import jakarta.validation.constraints.Size;

public record UpdateProjectRequest(
        @Size(min = 2, max = 120, message = "Project name must be between 2 and 120 characters")
        String name,

        @Size(max = 2000, message = "Description must be at most 2000 characters")
        String description,

        @Size(max = 500, message = "Repository reference must be at most 500 characters")
        String repositoryReference,

        EnvironmentType environmentType,

        Boolean archived
) {
}
