package com.cyberguard.admin;

import com.cyberguard.audit.AuditService;
import com.cyberguard.auth.AuthService;
import com.cyberguard.common.ApiException;
import com.cyberguard.user.Role;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.RoleRepository;
import com.cyberguard.user.UserAccount;
import com.cyberguard.user.UserRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/admin/users")
@PreAuthorize("hasRole('ADMIN')")
public class AdminUserController {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final AuditService auditService;
    private final AuthService authService;

    public AdminUserController(UserRepository userRepository,
                               RoleRepository roleRepository,
                               AuditService auditService,
                               AuthService authService) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.auditService = auditService;
        this.authService = authService;
    }

    @GetMapping
    @Transactional(readOnly = true)
    public List<AdminUserResponse> list() {
        return userRepository.findAllByOrderByFullNameAscEmailAsc().stream()
                .map(AdminUserResponse::from)
                .toList();
    }

    @PatchMapping("/{userId}")
    @Transactional
    public AdminUserResponse update(
            @PathVariable UUID userId,
            @RequestBody UpdateAdminUserRequest request,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        UserAccount actor = authService.getCurrentUser(authentication);
        UserAccount target = userRepository.findById(userId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "User not found."));

        boolean isSelf = actor.getId().equals(target.getId());
        boolean nextEnabled = request.enabled() != null ? request.enabled() : target.isEnabled();
        Set<RoleName> requestedRoles = request.roles();

        if (requestedRoles != null && requestedRoles.isEmpty()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "A user must have at least one role.");
        }

        if (isSelf) {
            if (!nextEnabled) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "You cannot disable your own admin account.");
            }
            if (requestedRoles != null && !requestedRoles.contains(RoleName.ADMIN)) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "You cannot remove your own ADMIN role.");
            }
        }

        boolean currentlyActiveAdmin = target.isEnabled() && target.hasRole(RoleName.ADMIN);
        boolean willRemainActiveAdmin = nextEnabled && (requestedRoles != null
                ? requestedRoles.contains(RoleName.ADMIN)
                : target.hasRole(RoleName.ADMIN));

        if (currentlyActiveAdmin && !willRemainActiveAdmin) {
            long otherActiveAdmins = userRepository.findAll().stream()
                    .filter(u -> !u.getId().equals(target.getId()) && u.isEnabled() && u.hasRole(RoleName.ADMIN))
                    .count();
            if (otherActiveAdmins == 0) {
                throw new ApiException(HttpStatus.BAD_REQUEST,
                        "Cannot remove or disable the last active ADMIN account.");
            }
        }

        List<String> previousRoles = target.getRoles().stream()
                .map(r -> r.getName().name())
                .sorted()
                .toList();
        boolean previousEnabled = target.isEnabled();

        target.setEnabled(nextEnabled);
        if (requestedRoles != null) {
            Set<Role> resolvedRoles = new HashSet<>();
            for (RoleName roleName : requestedRoles) {
                Role role = roleRepository.findByName(roleName)
                        .orElseThrow(() -> new ApiException(HttpStatus.BAD_REQUEST, "Unknown role: " + roleName));
                resolvedRoles.add(role);
            }
            target.setRoles(resolvedRoles);
        }

        UserAccount saved = userRepository.save(target);
        AdminUserResponse response = AdminUserResponse.from(saved);

        auditService.record(
                actor,
                "ADMIN_USER_UPDATED",
                "USER",
                saved.getId().toString(),
                "SUCCESS",
                "Updated " + saved.getEmail()
                        + " enabled=" + previousEnabled + "->" + saved.isEnabled()
                        + " roles=" + previousRoles + "->" + response.roles(),
                httpRequest.getRemoteAddr()
        );
        return response;
    }

    public record AdminUserResponse(
            UUID id,
            String email,
            String fullName,
            boolean enabled,
            List<String> roles,
            Instant createdAt,
            Instant updatedAt
    ) {
        public static AdminUserResponse from(UserAccount user) {
            List<String> roleNames = user.getRoles().stream()
                    .map(role -> role.getName().name())
                    .sorted()
                    .toList();
            return new AdminUserResponse(
                    user.getId(),
                    user.getEmail(),
                    user.getFullName(),
                    user.isEnabled(),
                    roleNames,
                    user.getCreatedAt(),
                    user.getUpdatedAt()
            );
        }
    }

    public record UpdateAdminUserRequest(
            Boolean enabled,
            Set<RoleName> roles
    ) {}
}
