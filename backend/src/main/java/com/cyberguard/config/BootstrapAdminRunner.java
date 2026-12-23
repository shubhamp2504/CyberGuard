package com.cyberguard.config;

import com.cyberguard.audit.AuditService;
import com.cyberguard.user.Role;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.RoleRepository;
import com.cyberguard.user.UserAccount;
import com.cyberguard.user.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.Locale;
import java.util.UUID;

@Component
public class BootstrapAdminRunner implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(BootstrapAdminRunner.class);

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuditService auditService;

    @Value("${cyberguard.bootstrap-admin.email:}")
    private String adminEmail;

    @Value("${cyberguard.bootstrap-admin.password:}")
    private String adminPassword;

    @Value("${cyberguard.bootstrap-admin.full-name:CyberGuard Admin}")
    private String adminFullName;

    public BootstrapAdminRunner(UserRepository userRepository,
                                RoleRepository roleRepository,
                                PasswordEncoder passwordEncoder,
                                AuditService auditService) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
        this.auditService = auditService;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        if (adminEmail == null || adminEmail.isBlank() || adminPassword == null || adminPassword.isBlank()) {
            return;
        }
        String normalizedEmail = adminEmail.trim().toLowerCase(Locale.ROOT);
        if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            return;
        }
        if (adminPassword.length() < 12) {
            log.warn("Skipping bootstrap admin creation because password does not meet minimum length (12 chars).");
            return;
        }
        Role adminRole = roleRepository.findByName(RoleName.ADMIN)
                .orElseThrow(() -> new IllegalStateException("ADMIN role missing from database"));

        UserAccount admin = new UserAccount(
                UUID.randomUUID(),
                normalizedEmail,
                adminFullName.trim().isEmpty() ? "CyberGuard Admin" : adminFullName.trim(),
                passwordEncoder.encode(adminPassword)
        );
        admin.addRole(adminRole);
        userRepository.save(admin);

        auditService.record(admin, "ADMIN_BOOTSTRAPPED", "USER", admin.getId().toString(),
                "SUCCESS", "Initial admin created from environment variables", "system");
        log.info("Bootstrap admin account created for {}", normalizedEmail);
    }
}
