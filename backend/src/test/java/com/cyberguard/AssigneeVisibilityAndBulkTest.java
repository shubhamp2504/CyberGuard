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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class AssigneeVisibilityAndBulkTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private UserRepository userRepository;
    @Autowired private RoleRepository roleRepository;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private AssetRepository assetRepository;
    @Autowired private ScanJobRepository scanJobRepository;
    @Autowired private FindingRepository findingRepository;

    @Test
    void assigneeSeesAndUpdatesAssignedFindingAndTypoEmailsAreRejected() throws Exception {
        Role devRole = roleRepository.findByName(RoleName.DEVELOPER).orElseThrow();
        String ownerEmail = "owner-" + UUID.randomUUID().toString().substring(0, 6) + "@cg.local";
        String assigneeEmail = "assignee-" + UUID.randomUUID().toString().substring(0, 6) + "@cg.local";

        UserAccount owner = new UserAccount(UUID.randomUUID(), ownerEmail, "Owner Dev", passwordEncoder.encode("StrongPass!123"));
        owner.getRoles().add(devRole);
        userRepository.save(owner);

        UserAccount assignee = new UserAccount(UUID.randomUUID(), assigneeEmail, "Assignee Dev", passwordEncoder.encode("StrongPass!123"));
        assignee.getRoles().add(devRole);
        userRepository.save(assignee);

        Project project = projectRepository.save(new Project(
                UUID.randomUUID(), "Shared Portal", "desc", owner, null, EnvironmentType.STAGING));
        Asset asset = assetRepository.save(new Asset(
                UUID.randomUUID(), project, null, "employer", AssetType.MODULE,
                "unified-portal/employer", ownerEmail, null, null, "SAST", null, null));
        asset.setAuthorisationStatus(AuthorisationStatus.AUTHORISED);
        assetRepository.save(asset);
        ScanJob scan = scanJobRepository.save(new ScanJob(
                UUID.randomUUID(), project, asset, owner, "SOURCE_BASELINE",
                "SAST", "ZIP_UPLOAD", "employer.zip", null));
        scan.setStatus(ScanStatus.COMPLETED);
        scanJobRepository.save(scan);

        Finding finding = findingRepository.save(new Finding(
                UUID.randomUUID(), project, asset, scan, "CYBERGUARD_BUILTIN",
                "CG-JAVA-SQL-CONCAT", "fp-bulk-" + UUID.randomUUID(),
                "SQL concat issue", "Dynamic SQL detected.",
                "SAST", FindingSeverity.MEDIUM, FindingConfidence.MEDIUM,
                "EmployerDao.java", 88, "SELECT ...", "Risk", "Fix", null, Instant.now()
        ));

        MockHttpSession ownerSession = login(ownerEmail, "StrongPass!123");
        MockHttpSession assigneeSession = login(assigneeEmail, "StrongPass!123");

        // Assignable users list includes both users.
        mockMvc.perform(get("/api/v1/users/assignable").session(ownerSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.email=='" + assigneeEmail + "')]").exists());

        // Typo email must be rejected cleanly with 400.
        mockMvc.perform(post("/api/v1/remediation/bulk-assign")
                        .session(ownerSession).with(csrf())
                        .contentType("application/json")
                        .content("{\"findingIds\":[\"" + finding.getId() + "\"],\"assigneeEmail\":\"typo@missing.local\",\"priority\":\"P1_CRITICAL\"}"))
                .andExpect(status().isBadRequest());

        // Valid bulk assign succeeds.
        mockMvc.perform(post("/api/v1/remediation/bulk-assign")
                        .session(ownerSession).with(csrf())
                        .contentType("application/json")
                        .content("{\"findingIds\":[\"" + finding.getId() + "\"],\"assigneeEmail\":\"" + assigneeEmail + "\",\"priority\":\"P1_CRITICAL\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.updatedCount").value(1));

        // Assignee can now see the finding in Findings, Remediation Board, and update its status!
        mockMvc.perform(get("/api/v1/findings").param("assignedToMe", "true").session(assigneeSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalItems").value(1))
                .andExpect(jsonPath("$.items[0].assigneeEmail").value(assigneeEmail));

        mockMvc.perform(get("/api/v1/remediation/board").param("assignedToMe", "true").session(assigneeSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].filePath").value("EmployerDao.java"))
                .andExpect(jsonPath("$[0].lineNumber").value(88));

        mockMvc.perform(patch("/api/v1/findings/" + finding.getId())
                        .session(assigneeSession).with(csrf())
                        .contentType("application/json")
                        .content("{\"status\":\"IN_PROGRESS\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("IN_PROGRESS"));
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
