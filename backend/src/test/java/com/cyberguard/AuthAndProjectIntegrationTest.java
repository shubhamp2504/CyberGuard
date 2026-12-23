package com.cyberguard;

import com.cyberguard.audit.AuditEventRepository;
import com.cyberguard.user.Role;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.RoleRepository;
import com.cyberguard.user.UserAccount;
import com.cyberguard.user.UserRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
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

import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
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
class AuthAndProjectIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RoleRepository roleRepository;

    @Autowired
    private AuditEventRepository auditEventRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @BeforeEach
    void setUp() {
        // Users created with unique emails per test so ordering is irrelevant.
    }

    @Test
    void healthEndpointIsAccessibleWithoutAuthentication() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));
    }

    @Test
    void protectedEndpointsRequireAuthentication() throws Exception {
        mockMvc.perform(get("/api/v1/auth/me"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/v1/projects"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void stateChangingRequestsRequireCsrfToken() throws Exception {
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "fullName", "No CSRF",
                                "email", uniqueEmail("nocsrf"),
                                "password", "StrongPass!123"
                        ))))
                .andExpect(status().isForbidden());
    }

    @Test
    void registerLoginProjectCrudAndIsolationWorkEndToEnd() throws Exception {
        String emailA = uniqueEmail("alice");
        String emailB = uniqueEmail("bob");
        String password = "StrongPassword!123";

        // Register Alice -> default role DEVELOPER, never exposes passwordHash
        mockMvc.perform(post("/api/v1/auth/register").with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "fullName", "Alice Dev",
                                "email", emailA,
                                "password", password
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.email").value(emailA))
                .andExpect(jsonPath("$.roles[0]").value("DEVELOPER"))
                .andExpect(jsonPath("$.passwordHash").doesNotExist());

        // Duplicate registration rejected
        mockMvc.perform(post("/api/v1/auth/register").with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "fullName", "Alice Dup",
                                "email", emailA,
                                "password", password
                        ))))
                .andExpect(status().isConflict());

        // Wrong password rejected and audited
        mockMvc.perform(post("/api/v1/auth/login").with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", emailA,
                                "password", "WrongPassword!999"
                        ))))
                .andExpect(status().isUnauthorized());

        // Login Alice
        MockHttpSession aliceSession = login(emailA, password);

        // Create project as Alice
        MvcResult createResult = mockMvc.perform(post("/api/v1/projects")
                        .session(aliceSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "Portal Core",
                                "description", "Main portal backend",
                                "repositoryReference", "git@example.internal:portal/core.git",
                                "environmentType", "STAGING"
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.name").value("Portal Core"))
                .andExpect(jsonPath("$.environmentType").value("STAGING"))
                .andReturn();

        String projectId = objectMapper.readTree(createResult.getResponse().getContentAsString()).get("id").asText();

        // Alice sees her project and dashboard summary reflects it
        mockMvc.perform(get("/api/v1/projects").session(aliceSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalItems").value(1))
                .andExpect(jsonPath("$.items[0].id").value(projectId));

        mockMvc.perform(get("/api/v1/dashboard/summary").session(aliceSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalProjects").value(1))
                .andExpect(jsonPath("$.openFindings").value(0));

        // DEVELOPER cannot read global audit log
        mockMvc.perform(get("/api/v1/audit-events").session(aliceSession))
                .andExpect(status().isForbidden());

        // Register & login Bob (another DEVELOPER)
        register(emailB, "Bob Dev", password);
        MockHttpSession bobSession = login(emailB, password);

        // Cross-project isolation: Bob cannot see, read, modify, or delete Alice's project
        mockMvc.perform(get("/api/v1/projects").session(bobSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalItems").value(0));

        mockMvc.perform(get("/api/v1/projects/" + projectId).session(bobSession))
                .andExpect(status().isForbidden());

        mockMvc.perform(patch("/api/v1/projects/" + projectId)
                        .session(bobSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("name", "Hijacked"))))
                .andExpect(status().isForbidden());

        mockMvc.perform(delete("/api/v1/projects/" + projectId)
                        .session(bobSession).with(csrf()))
                .andExpect(status().isForbidden());

        // Alice updates and deletes her project
        mockMvc.perform(patch("/api/v1/projects/" + projectId)
                        .session(aliceSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("name", "Portal Core v2"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("Portal Core v2"));

        // Seed ADMIN and confirm cross-project visibility + audit events
        String adminEmail = uniqueEmail("admin");
        seedUserWithRole(adminEmail, "Admin User", password, RoleName.ADMIN);
        MockHttpSession adminSession = login(adminEmail, password);

        mockMvc.perform(get("/api/v1/projects/" + projectId).session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("Portal Core v2"));

        MvcResult auditResult = mockMvc.perform(get("/api/v1/audit-events").session(adminSession))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode auditItems = objectMapper.readTree(auditResult.getResponse().getContentAsString()).get("items");
        assertThat(auditItems.size()).isGreaterThan(0);

        mockMvc.perform(delete("/api/v1/projects/" + projectId)
                        .session(aliceSession).with(csrf()))
                .andExpect(status().isNoContent());

        // Logout invalidates session
        mockMvc.perform(post("/api/v1/auth/logout").session(aliceSession).with(csrf()))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/api/v1/auth/me").session(aliceSession))
                .andExpect(status().isUnauthorized());

        assertThat(auditEventRepository.count()).isGreaterThan(0);
    }

    @Test
    void readOnlyUserCannotCreateProjects() throws Exception {
        String roEmail = uniqueEmail("readonly");
        String password = "StrongPassword!123";
        seedUserWithRole(roEmail, "Viewer User", password, RoleName.READ_ONLY);

        MockHttpSession session = login(roEmail, password);

        mockMvc.perform(post("/api/v1/projects")
                        .session(session).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "Should Fail",
                                "environmentType", "LAB"
                        ))))
                .andExpect(status().isForbidden());
    }

    private void register(String email, String fullName, String password) throws Exception {
        mockMvc.perform(post("/api/v1/auth/register").with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "fullName", fullName,
                                "email", email,
                                "password", password
                        ))))
                .andExpect(status().isCreated());
    }

    private MockHttpSession login(String email, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/auth/login").with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", email,
                                "password", password
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    private void seedUserWithRole(String email, String fullName, String rawPassword, RoleName roleName) {
        Role role = roleRepository.findByName(roleName).orElseThrow();
        UserAccount user = new UserAccount(UUID.randomUUID(), email, fullName, passwordEncoder.encode(rawPassword));
        user.addRole(role);
        userRepository.save(user);
    }

    private String uniqueEmail(String prefix) {
        return prefix + "-" + UUID.randomUUID().toString().substring(0, 8) + "@cyberguard.local";
    }
}
