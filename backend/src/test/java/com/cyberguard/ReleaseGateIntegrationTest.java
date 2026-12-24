package com.cyberguard;

import com.cyberguard.asset.Asset;
import com.cyberguard.asset.AssetRepository;
import com.cyberguard.asset.AssetType;
import com.cyberguard.asset.AuthorisationStatus;
import com.cyberguard.finding.Finding;
import com.cyberguard.finding.FindingConfidence;
import com.cyberguard.finding.FindingRepository;
import com.cyberguard.finding.FindingSeverity;
import com.cyberguard.project.EnvironmentType;
import com.cyberguard.project.Project;
import com.cyberguard.project.ProjectRepository;
import com.cyberguard.releasegate.SonarQubeSnapshot;
import com.cyberguard.releasegate.SonarQubeSnapshotRepository;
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

import java.time.Instant;
import java.util.UUID;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class ReleaseGateIntegrationTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private UserRepository userRepository;
    @Autowired private RoleRepository roleRepository;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private AssetRepository assetRepository;
    @Autowired private ScanJobRepository scanJobRepository;
    @Autowired private FindingRepository findingRepository;
    @Autowired private SonarQubeSnapshotRepository snapshotRepository;

    @Test
    void evaluatesGoConditionalGoAndNoGoWithSonarQubeSnapshot() throws Exception {
        String email = "rg-" + UUID.randomUUID().toString().substring(0, 8) + "@cyberguard.local";
        Role devRole = roleRepository.findByName(RoleName.DEVELOPER).orElseThrow();
        UserAccount owner = new UserAccount(UUID.randomUUID(), email, "Release Owner", passwordEncoder.encode("StrongPass!123"));
        owner.addRole(devRole);
        owner = userRepository.save(owner);

        Project project = projectRepository.save(new Project(
                UUID.randomUUID(), "RG Portal", "desc", owner, null, EnvironmentType.STAGING));

        MockHttpSession session = (MockHttpSession) mockMvc.perform(post("/api/v1/auth/login")
                        .with(csrf())
                        .contentType("application/json")
                        .content("{\"email\":\"" + email + "\",\"password\":\"StrongPass!123\"}"))
                .andExpect(status().isOk())
                .andReturn().getRequest().getSession(false);

        // 1. Clean project without SonarQube sync => CONDITIONAL_GO
        mockMvc.perform(get("/api/v1/release-gate/projects/" + project.getId()).session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verdict").value("CONDITIONAL_GO"))
                .andExpect(jsonPath("$.failCount").value(0))
                .andExpect(jsonPath("$.warnCount").value(1));

        // 2. Attach passing SonarQube snapshot (82.5% coverage) => GO
        snapshotRepository.save(new SonarQubeSnapshot(
                UUID.randomUUID(), project, "demo_key", "http://127.0.0.1:9000",
                "OK", "[]", 0, 0, 0, 2, 82.5, 1.2, 5000, "A", "A", "A",
                true, "Synced OK", owner, Instant.now()
        ));
        mockMvc.perform(get("/api/v1/release-gate/projects/" + project.getId()).session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verdict").value("GO"))
                .andExpect(jsonPath("$.sonarSnapshot.qualityGateStatus").value("OK"))
                .andExpect(jsonPath("$.sonarSnapshot.coverage").value(82.5));

        // 3. Add a CRITICAL open finding => NO_GO
        Asset asset = assetRepository.save(new Asset(
                UUID.randomUUID(), project, null, "web", AssetType.MODULE,
                "rg/web", email, null, null, "SAST", null, null));
        asset.setAuthorisationStatus(AuthorisationStatus.AUTHORISED);
        assetRepository.save(asset);
        ScanJob scan = scanJobRepository.save(new ScanJob(
                UUID.randomUUID(), project, asset, owner, "SOURCE_BASELINE", "SAST", "ZIP_UPLOAD", "w.zip", null));
        scan.setStatus(ScanStatus.COMPLETED);
        scanJobRepository.save(scan);
        findingRepository.save(new Finding(
                UUID.randomUUID(), project, asset, scan, "CYBERGUARD_BUILTIN",
                "CG-SECRET-TOKEN", "fp-crit-" + UUID.randomUUID(),
                "Hardcoded token", "desc", "SECRETS", FindingSeverity.CRITICAL, FindingConfidence.HIGH,
                "app.properties", 1, "[REDACTED]", "impact", "fix", null, Instant.now()
        ));

        mockMvc.perform(get("/api/v1/release-gate/projects/" + project.getId()).session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verdict").value("NO_GO"))
                .andExpect(jsonPath("$.failCount").value(2)); // CRITICAL + SECRETS

        // 4. Reject invalid SonarQube project key
        mockMvc.perform(post("/api/v1/release-gate/projects/" + project.getId() + "/sonarqube-sync")
                        .session(session).with(csrf())
                        .contentType("application/json")
                        .content("{\"sonarProjectKey\":\"bad key with spaces;rm\"}"))
                .andExpect(status().isBadRequest());
    }
}
