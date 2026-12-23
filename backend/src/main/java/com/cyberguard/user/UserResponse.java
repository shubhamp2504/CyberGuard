package com.cyberguard.user;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record UserResponse(
        UUID id,
        String email,
        String fullName,
        List<String> roles,
        Instant createdAt
) {
    public static UserResponse from(UserAccount user) {
        List<String> roleNames = user.getRoles().stream()
                .map(role -> role.getName().name())
                .sorted()
                .toList();
        return new UserResponse(user.getId(), user.getEmail(), user.getFullName(), roleNames, user.getCreatedAt());
    }
}
