package com.cyberguard;

import com.cyberguard.asset.Asset;
import com.cyberguard.asset.AssetRepository;
import com.cyberguard.asset.AssetType;
import com.cyberguard.asset.AuthorisationStatus;
import com.cyberguard.finding.Finding;
import com.cyberguard.finding.FindingConfidence;
import com.cyberguard.finding.FindingRepository;
import com.cyberguard.finding.FindingSeverity;
import com.cyberguard.finding.FindingStatus;
import com.cyberguard.project.EnvironmentType;
import com.cyberguard.project.Project;
import com.cyberguard.project.ProjectRepository;
import com.cyberguard.scan.ScanJob;
import com.cyberguard.scan.ScanJobRepository;
import com.cyberguard.scan.ScanStatus;
import com.cyberguard.user.Role;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.RoleRepository;
import com.cyberguard.user.UserAccount;
import com.cyberguard.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class AdminUsersAndSlaTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private UserRepository userRepository;
    @Autowired private RoleRepository roleRepository;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private AssetRepository assetRepository;
    @Autowired private ScanJobRepository scanJobRepository;
    @Autowired private FindingRepository findingRepository;

    @Test
    void adminUserManagementEnforcesRbacSelfLockoutGuardAndComputesOverdueSlaAndTrend() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String adminEmail = "admin-" + suffix + "@cyberguard.local";
        String devEmail = "dev-" + suffix + "@cyberguard.local";

        Role adminRole = roleRepository.findByName(RoleName.ADMIN).orElseThrow();
        Role devRole = roleRepository.findByName(RoleName.DEVELOPER).orElseThrow();

        UserAccount admin = new UserAccount(UUID.randomUUID(), adminEmail, "Admin User", passwordEncoder.encode("StrongPass!123"));
        admin.addRole(adminRole);
        admin = userRepository.save(admin);

        UserAccount dev = new UserAccount(UUID.randomUUID(), devEmail, "Dev User", passwordEncoder.encode("StrongPass!123"));
        dev.addRole(devRole);
        dev = userRepository.save(dev);

        Project project = projectRepository.save(new Project(
                UUID.randomUUID(), "SLA Test Portal", "desc", dev, null, EnvironmentType.STAGING));
        Asset asset = assetRepository.save(new Asset(
                UUID.randomUUID(), project, null, "api", AssetType.MODULE,
                "portal/api", devEmail, null, null, "SAST", null, null));
        asset.setAuthorisationStatus(AuthorisationStatus.AUTHORISED);
        assetRepository.save(asset);

        ScanJob scan = scanJobRepository.save(new ScanJob(
                UUID.randomUUID(), project, asset, dev, "SOURCE_BASELINE",
                "SAST", "ZIP_ARCHIVE", "api.zip", null));
        scan.setStatus(ScanStatus.COMPLETED);
        scanJobRepository.save(scan);

        // CRITICAL finding seen 10 days ago (> 7-day SLA) => MUST count as overdue
        Instant tenDaysAgo = Instant.now().minus(Duration.ofDays(10));
        findingRepository.save(new Finding(
                UUID.randomUUID(), project, asset, scan, "CYBERGUARD_BUILTIN",
                "CG-SECRET-TOKEN", "fp-overdue-" + suffix,
                "Overdue critical secret", "desc", "SECRETS",
                FindingSeverity.CRITICAL, FindingConfidence.HIGH,
                "app.properties", 1, "[REDACTED]", "impact", "fix", null, tenDaysAgo
        ));

        // FIXED finding => MTTR should be numeric (>= 0)
        Finding fixedFinding = new Finding(
                UUID.randomUUID(), project, asset, scan, "CYBERGUARD_BUILTIN",
                "CG-JAVA-SQL-CONCAT", "fp-fixed-" + suffix,
                "Fixed SQL finding", "desc", "SAST",
                FindingSeverity.MEDIUM, FindingConfidence.MEDIUM,
                "Dao.java", 12, "[REDACTED]", "impact", "fix", null, Instant.now().minus(Duration.ofDays(2))
        );
        fixedFinding.setStatus(FindingStatus.FIXED);
        findingRepository.save(fixedFinding);

        // Developer login: MUST get 403 on /api/v1/admin/users
        MockHttpSession devSession = login(devEmail, "StrongPass!123");
        mockMvc.perform(get("/api/v1/admin/users").session(devSession))
                .andExpect(status().isForbidden());

        // Developer dashboard summary: overdueSlaFindings >= 1, trend30Days length == 30, avgMttrDays present
        mockMvc.perform(get("/api/v1/dashboard/summary").session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.overdueSlaFindings").value(1))
                .andExpect(jsonPath("$.avgMttrDays").isNumber())
                .andExpect(jsonPath("$.trend30Days.length()").value(30));

        // Admin login: list users, promote dev -> SECURITY_ANALYST + DEVELOPER, disable/enable dev
        MockHttpSession adminSession = login(adminEmail, "StrongPass!123");
        mockMvc.perform(get("/api/v1/admin/users").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.email=='" + devEmail + "')].enabled").value(true));

        // Self-lockout guard: cannot disable self
        mockMvc.perform(patch("/api/v1/admin/users/" + admin.getId())
                        .session(adminSession)
                        .with(csrf())
                        .contentType("application/json")
                        .content("{\"enabled\":false}"))
                .andExpect(status().isBadRequest());

        // Self-lockout guard: cannot remove own ADMIN role
        mockMvc.perform(patch("/api/v1/admin/users/" + admin.getId())
                        .session(adminSession)
                        .with(csrf())
                        .contentType("application/json")
                        .content("{\"roles\":[\"DEVELOPER\"]}"))
                .andExpect(status().isBadRequest());

        // Empty roles guard
        mockMvc.perform(patch("/api/v1/admin/users/" + dev.getId())
                        .session(adminSession)
                        .with(csrf())
                        .contentType("application/json")
                        .content("{\"roles\":[]}"))
                .andExpect(status().isBadRequest());

        // Valid role promotion & disable
        mockMvc.perform(patch("/api/v1/admin/users/" + dev.getId())
                        .session(adminSession)
                        .with(csrf())
                        .contentType("application/json")
                        .content("{\"enabled\":false,\"roles\":[\"DEVELOPER\",\"SECURITY_ANALYST\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(false))
                .andExpect(jsonPath("$.roles[0]").value("DEVELOPER"))
                .andExpect(jsonPath("$.roles[1]").value("SECURITY_ANALYST"));
    }

    private MockHttpSession login(String email, String password) throws Exception {
        return (MockHttpSession) mockMvc.perform(post("/api/v1/auth/login")
                        .with(csrf())
                        .contentType("application/json")
                        .content("{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andReturn()
                .getRequest()
                .getSession(false);
    }
}
