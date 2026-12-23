package com.cyberguard.auth;

import com.cyberguard.audit.AuditService;
import com.cyberguard.common.ApiException;
import com.cyberguard.user.Role;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.RoleRepository;
import com.cyberguard.user.UserAccount;
import com.cyberguard.user.UserRepository;
import com.cyberguard.user.UserResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Locale;
import java.util.UUID;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuditService auditService;

    public AuthService(UserRepository userRepository,
                       RoleRepository roleRepository,
                       PasswordEncoder passwordEncoder,
                       AuditService auditService) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
        this.auditService = auditService;
    }

    @Transactional
    public UserResponse register(RegisterRequest request, String ipAddress) {
        String normalizedEmail = request.email().trim().toLowerCase(Locale.ROOT);
        if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            auditService.recordAnonymous(normalizedEmail, "USER_REGISTER_DUPLICATE", "USER", null,
                    "DENIED", "Email already registered", ipAddress);
            throw new ApiException(HttpStatus.CONFLICT, "An account with this email already exists.");
        }

        Role developerRole = roleRepository.findByName(RoleName.DEVELOPER)
                .orElseThrow(() -> new IllegalStateException("DEVELOPER role is missing"));

        UserAccount user = new UserAccount(
                UUID.randomUUID(),
                normalizedEmail,
                request.fullName().trim(),
                passwordEncoder.encode(request.password())
        );
        user.addRole(developerRole);
        UserAccount saved = userRepository.save(user);

        auditService.record(saved, "USER_REGISTERED", "USER", saved.getId().toString(),
                "SUCCESS", "Registered with default role DEVELOPER", ipAddress);

        return UserResponse.from(saved);
    }

    @Transactional(readOnly = true)
    public UserAccount getCurrentUser(Authentication authentication) {
        if (authentication == null || !authentication.isAuthenticated()) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Authentication required.");
        }
        return userRepository.findByEmailIgnoreCase(authentication.getName())
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "User account not found."));
    }
}
