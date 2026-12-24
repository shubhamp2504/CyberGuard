package com.cyberguard;

import com.cyberguard.asset.Asset;
import com.cyberguard.asset.AssetRepository;
import com.cyberguard.asset.AssetType;
import com.cyberguard.asset.AuthorisationStatus;
import com.cyberguard.endpoint.EndpointAuthStatus;
import com.cyberguard.endpoint.EndpointEntry;
import com.cyberguard.endpoint.EndpointEntryRepository;
import com.cyberguard.endpoint.EndpointSourceKind;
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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class ThreatIntelAndDashboardIntegrationTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private UserRepository userRepository;
    @Autowired private RoleRepository roleRepository;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private AssetRepository assetRepository;
    @Autowired private ScanJobRepository scanJobRepository;
    @Autowired private FindingRepository findingRepository;
    @Autowired private EndpointEntryRepository endpointRepository;

    @Test
    void developerCannotSyncThreatFeedAndGetsAccurateDistinctMetricsAndGuidance() throws Exception {
        String email = "dev-" + UUID.randomUUID().toString().substring(0, 8) + "@cyberguard.local";
        Role devRole = roleRepository.findByName(RoleName.DEVELOPER).orElseThrow();
        UserAccount user = new UserAccount(UUID.randomUUID(), email, "Dev User", passwordEncoder.encode("StrongPass!123"));
        user.getRoles().add(devRole);
        userRepository.save(user);

        Project project = projectRepository.save(new Project(
                UUID.randomUUID(), "Test Portal", "desc", user, null, EnvironmentType.STAGING));
        Asset asset = assetRepository.save(new Asset(
                UUID.randomUUID(), project, null, "employer", AssetType.MODULE,
                "unified-portal/employer", email, null, null, "SAST,SECRETS,SCA", null, null));
        asset.setAuthorisationStatus(AuthorisationStatus.AUTHORISED);
        assetRepository.save(asset);

        ScanJob scan = scanJobRepository.save(new ScanJob(
                UUID.randomUUID(), project, asset, user, "SOURCE_BASELINE",
                "SAST", "ZIP_ARCHIVE", "employer.zip", null));
        scan.setStatus(ScanStatus.COMPLETED);
        scanJobRepository.save(scan);

        // One endpoint with BOTH ANON_OR_PUBLIC and BOLA_MANUAL_REVIEW must count ONCE (1, not 2).
        endpointRepository.save(new EndpointEntry(
                UUID.randomUUID(), project, asset, EndpointSourceKind.SPRING_MVC_SOURCE,
                "GET", "/no-auth/member/{id}", "DemoController", "getMember",
                "JSON", EndpointAuthStatus.ANON_OR_PUBLIC, "anon", "BOLA_MANUAL_REVIEW",
                "DemoController.java", 12
        ));

        findingRepository.save(new Finding(
                UUID.randomUUID(), project, asset, scan, "CYBERGUARD_BUILTIN",
                "CG-JAVA-SQL-CONCAT", "fp-sql-" + UUID.randomUUID(),
                "Potential SQL concatenation", "Dynamic SQL string detected.",
                "SAST", FindingSeverity.MEDIUM, FindingConfidence.MEDIUM,
                "Dao.java", 42, "SELECT * FROM t WHERE id = ' + id",
                "SQL injection risk", "Use PreparedStatement", null, Instant.now()
        ));

        MockHttpSession session = (MockHttpSession) mockMvc.perform(post("/api/v1/auth/login")
                        .with(csrf())
                        .contentType("application/json")
                        .content("{\"email\":\"" + email + "\",\"password\":\"StrongPass!123\"}"))
                .andExpect(status().isOk())
                .andReturn()
                .getRequest()
                .getSession(false);

        // DEVELOPER must be blocked from triggering external threat feed sync.
        mockMvc.perform(post("/api/v1/threat-intel/sync").session(session).with(csrf()))
                .andExpect(status().isForbidden());

        // Distinct Broken Access / BOLA count must be 1 (not double-counted as 2).
        mockMvc.perform(get("/api/v1/dashboard/summary").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attackVectors[?(@.id=='BROKEN_ACCESS')].endpointCount").value(1));

        // Rule filter returns exact finding enriched with industry-standard guidance & SLA.
        mockMvc.perform(get("/api/v1/findings").param("rule", "SQL").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalItems").value(1))
                .andExpect(jsonPath("$.items[0].guidance.slaDays").value(90))
                .andExpect(jsonPath("$.items[0].guidance.standards[0]").value("CWE-89"))
                .andExpect(jsonPath("$.items[0].guidance.vulnerableExample").isNotEmpty())
                .andExpect(jsonPath("$.items[0].guidance.secureExample").isNotEmpty())
                .andExpect(jsonPath("$.items[0].guidance.verificationSteps[0]").isNotEmpty())
                .andExpect(jsonPath("$.items[0].guidance.references[0].url").isNotEmpty());
    }
}
