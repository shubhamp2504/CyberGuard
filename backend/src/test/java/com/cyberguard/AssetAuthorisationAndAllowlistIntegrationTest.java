package com.cyberguard;

import com.cyberguard.user.Role;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.RoleRepository;
import com.cyberguard.user.UserAccount;
import com.cyberguard.user.UserRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AssetAuthorisationAndAllowlistIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RoleRepository roleRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Test
    void multiModuleAssetsAuthorisationSafetyGateAndIsolationWork() throws Exception {
        String pw = "StrongPass!2026";
        String aliceEmail = uniqueEmail("alice-p2");
        String bobEmail = uniqueEmail("bob-p2");
        seedUser(aliceEmail, "Alice", pw, RoleName.DEVELOPER);
        seedUser(bobEmail, "Bob", pw, RoleName.DEVELOPER);

        MockHttpSession alice = login(aliceEmail, pw);
        MockHttpSession bob = login(bobEmail, pw);

        // Alice creates project
        String projectId = createProject(alice, "Unified Portal");

        // Register parent repo asset
        MvcResult parentRes = mockMvc.perform(post("/api/v1/projects/" + projectId + "/assets")
                        .session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "unified-portal",
                                "assetType", "REPOSITORY",
                                "canonicalTarget", "git@internal:epfo/unified-portal.git",
                                "ownerContact", "platform@example.org",
                                "allowedTestMethods", List.of("SAST", "SECRETS", "SCA")
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.authorisationStatus").value("PENDING"))
                .andReturn();
        String parentId = objectMapper.readTree(parentRes.getResponse().getContentAsString()).get("id").asText();

        // Register child module asset
        MvcResult childRes = mockMvc.perform(post("/api/v1/projects/" + projectId + "/assets")
                        .session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "employer",
                                "assetType", "MODULE",
                                "canonicalTarget", "unified-portal/employer",
                                "parentAssetId", parentId,
                                "ownerContact", "employer-team@example.org",
                                "allowedTestMethods", List.of("SAST", "SECRETS", "SCA")
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.parentAssetId").value(parentId))
                .andExpect(jsonPath("$.parentAssetName").value("unified-portal"))
                .andReturn();
        String childId = objectMapper.readTree(childRes.getResponse().getContentAsString()).get("id").asText();

        // Cycle prevention: parent cannot become child of its own child
        mockMvc.perform(patch("/api/v1/assets/" + parentId)
                        .session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("parentAssetId", childId))))
                .andExpect(status().isBadRequest());

        // Path traversal rejected
        mockMvc.perform(post("/api/v1/projects/" + projectId + "/assets")
                        .session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "bad-path",
                                "assetType", "MODULE",
                                "canonicalTarget", "../../etc/passwd",
                                "ownerContact", "dev@example.org"
                        ))))
                .andExpect(status().isBadRequest());

        // Safety gate blocks PENDING asset
        mockMvc.perform(post("/api/v1/assets/" + childId + "/safety-check")
                        .session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("requestedMethod", "SAST"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(false));

        // Cross-project isolation: Bob cannot read or authorise Alice's asset
        mockMvc.perform(get("/api/v1/projects/" + projectId + "/assets").session(bob))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/assets/" + childId + "/authorisation")
                        .session(bob).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "status", "AUTHORISED",
                                "evidenceReference", "FORGED",
                                "approvedByName", "Bob"
                        ))))
                .andExpect(status().isForbidden());

        // Alice authorises child asset
        mockMvc.perform(post("/api/v1/assets/" + childId + "/authorisation")
                        .session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "status", "AUTHORISED",
                                "evidenceReference", "CAB-2026-0412",
                                "approvedByName", "Security Lead",
                                "validUntil", Instant.now().plus(30, ChronoUnit.DAYS).toString()
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.status").value("AUTHORISED"));

        // Safety gate now allows SAST, blocks disallowed PASSIVE_WEB
        mockMvc.perform(post("/api/v1/assets/" + childId + "/safety-check")
                        .session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("requestedMethod", "SAST"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(true));

        mockMvc.perform(post("/api/v1/assets/" + childId + "/safety-check")
                        .session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("requestedMethod", "PASSIVE_WEB"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(false));

        // Dashboard reflects 1 authorised asset
        mockMvc.perform(get("/api/v1/dashboard/summary").session(alice))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorisedAssets").value(1));

        // Revoking blocks scans immediately
        mockMvc.perform(post("/api/v1/assets/" + childId + "/authorisation")
                        .session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "status", "REVOKED",
                                "evidenceReference", "CAB-2026-0413",
                                "approvedByName", "Security Lead"
                        ))))
                .andExpect(status().isCreated());

        mockMvc.perform(post("/api/v1/assets/" + childId + "/safety-check")
                        .session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("requestedMethod", "SAST"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(false));
    }

    @Test
    void allowlistControlsSsrfGateForInternalStagingTarget() throws Exception {
        String pw = "StrongPass!2026";
        String adminEmail = uniqueEmail("admin-p2");
        String devEmail = uniqueEmail("dev-p2");
        seedUser(adminEmail, "Admin", pw, RoleName.ADMIN);
        seedUser(devEmail, "Dev", pw, RoleName.DEVELOPER);

        MockHttpSession admin = login(adminEmail, pw);
        MockHttpSession dev = login(devEmail, pw);

        // Developer cannot view or create allowlist entries
        mockMvc.perform(get("/api/v1/admin/allowlist").session(dev))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/admin/allowlist").session(dev).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "hostOrCidr", "10.99.0.0/24",
                                "entryType", "CIDR",
                                "authorisationReference", "T-1",
                                "justification", "Dev try",
                                "expiresAt", Instant.now().plus(7, ChronoUnit.DAYS).toString()
                        ))))
                .andExpect(status().isForbidden());

        // Admin cannot allowlist 0.0.0.0/0, metadata, or past expiry
        mockMvc.perform(post("/api/v1/admin/allowlist").session(admin).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "hostOrCidr", "0.0.0.0/0",
                                "entryType", "CIDR",
                                "authorisationReference", "T-BAD",
                                "justification", "Too broad",
                                "expiresAt", Instant.now().plus(7, ChronoUnit.DAYS).toString()
                        ))))
                .andExpect(status().isBadRequest());

        mockMvc.perform(post("/api/v1/admin/allowlist").session(admin).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "hostOrCidr", "169.254.0.0/16",
                                "entryType", "CIDR",
                                "authorisationReference", "T-META",
                                "justification", "Includes metadata",
                                "expiresAt", Instant.now().plus(7, ChronoUnit.DAYS).toString()
                        ))))
                .andExpect(status().isBadRequest());

        // Create & authorise loopback website asset — blocked by SSRF guard by default
        String projectId = createProject(admin, "Lab Project");
        MvcResult webRes = mockMvc.perform(post("/api/v1/projects/" + projectId + "/assets")
                        .session(admin).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "Local Lab App",
                                "assetType", "WEBSITE",
                                "canonicalTarget", "http://127.0.0.1:8088/actuator/health",
                                "ownerContact", "sec@example.org",
                                "allowedTestMethods", List.of("PASSIVE_WEB")
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String webId = objectMapper.readTree(webRes.getResponse().getContentAsString()).get("id").asText();

        mockMvc.perform(post("/api/v1/assets/" + webId + "/authorisation")
                        .session(admin).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "status", "AUTHORISED",
                                "evidenceReference", "LAB-001",
                                "approvedByName", "Admin"
                        ))))
                .andExpect(status().isCreated());

        // Blocked before allowlist
        mockMvc.perform(post("/api/v1/assets/" + webId + "/safety-check")
                        .session(admin).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("requestedMethod", "PASSIVE_WEB"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(false));

        // Admin adds narrow /32 allowlist entry -> now allowed
        MvcResult allowRes = mockMvc.perform(post("/api/v1/admin/allowlist").session(admin).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "hostOrCidr", "127.0.0.1/32",
                                "entryType", "CIDR",
                                "authorisationReference", "LAB-ALLOW-001",
                                "justification", "Explicit local training app verification",
                                "expiresAt", Instant.now().plus(1, ChronoUnit.DAYS).toString()
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String entryId = objectMapper.readTree(allowRes.getResponse().getContentAsString()).get("id").asText();

        mockMvc.perform(post("/api/v1/assets/" + webId + "/safety-check")
                        .session(admin).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("requestedMethod", "PASSIVE_WEB"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(true))
                .andExpect(jsonPath("$.allowlistMatched").value(true));

        // Clean up allowlist entry and confirm blocked again
        mockMvc.perform(delete("/api/v1/admin/allowlist/" + entryId).session(admin).with(csrf()))
                .andExpect(status().isNoContent());

        mockMvc.perform(post("/api/v1/assets/" + webId + "/safety-check")
                        .session(admin).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("requestedMethod", "PASSIVE_WEB"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(false));
    }

    private String createProject(MockHttpSession session, String name) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/v1/projects")
                        .session(session).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", name + "-" + UUID.randomUUID().toString().substring(0, 6),
                                "environmentType", "STAGING"
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        return objectMapper.readTree(res.getResponse().getContentAsString()).get("id").asText();
    }

    private MockHttpSession login(String email, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/auth/login").with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", email, "password", password))))
                .andExpect(status().isOk())
                .andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    private void seedUser(String email, String name, String rawPw, RoleName roleName) {
        Role role = roleRepository.findByName(roleName).orElseThrow();
        UserAccount user = new UserAccount(UUID.randomUUID(), email, name, passwordEncoder.encode(rawPw));
        user.addRole(role);
        userRepository.save(user);
    }

    private String uniqueEmail(String prefix) {
        return prefix + "-" + UUID.randomUUID().toString().substring(0, 8) + "@cyberguard.local";
    }
}
