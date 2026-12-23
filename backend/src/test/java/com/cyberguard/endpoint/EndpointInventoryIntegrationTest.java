package com.cyberguard.endpoint;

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
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class EndpointInventoryIntegrationTest {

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
    void openApiImportSpringMvcDiscoverySummaryAndIsolationWork() throws Exception {
        String pw = "StrongPass!2026";
        String aliceEmail = uniqueEmail("alice-p4");
        String bobEmail = uniqueEmail("bob-p4");
        seedUser(aliceEmail, "Alice", pw, RoleName.DEVELOPER);
        seedUser(bobEmail, "Bob", pw, RoleName.DEVELOPER);

        MockHttpSession alice = login(aliceEmail, pw);
        MockHttpSession bob = login(bobEmail, pw);

        MvcResult projRes = mockMvc.perform(post("/api/v1/projects")
                        .session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "EndpointPortal-" + UUID.randomUUID().toString().substring(0, 6),
                                "environmentType", "STAGING"
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String projectId = objectMapper.readTree(projRes.getResponse().getContentAsString()).get("id").asText();

        MvcResult assetRes = mockMvc.perform(post("/api/v1/projects/" + projectId + "/assets")
                        .session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "employer",
                                "assetType", "MODULE",
                                "canonicalTarget", "unified-portal/employer",
                                "ownerContact", "team@example.org"
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String assetId = objectMapper.readTree(assetRes.getResponse().getContentAsString()).get("id").asText();

        // 1. OpenAPI import
        String openApi = """
                openapi: 3.0.3
                info:
                  title: Demo API
                  version: 1.0
                paths:
                  /api/v1/orders/{orderId}:
                    get:
                      operationId: getOrder
                """;
        mockMvc.perform(post("/api/v1/assets/" + assetId + "/openapi/import")
                        .session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "content", openApi,
                                "sourceLabel", "demo-openapi.yaml"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.discoveredCount").value(1))
                .andExpect(jsonPath("$.anonOrMissingAuthCount").value(1))
                .andExpect(jsonPath("$.bolaReviewCount").value(1));

        // 2. Spring MVC source route discovery via ZIP
        MockMultipartFile zip = new MockMultipartFile("file", "routes.zip", "application/zip", buildRouteZip());
        mockMvc.perform(multipart("/api/v1/assets/" + assetId + "/routes/discover")
                        .file(zip).session(alice).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sourceKind").value("SPRING_MVC_SOURCE"))
                .andExpect(jsonPath("$.discoveredCount").value(1))
                .andExpect(jsonPath("$.anonOrMissingAuthCount").value(1));

        // 3. Alice sees both; Bob sees 0
        mockMvc.perform(get("/api/v1/endpoints/summary").session(alice))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalEndpoints").value(2))
                .andExpect(jsonPath("$.openApiCount").value(1))
                .andExpect(jsonPath("$.springMvcCount").value(1));

        mockMvc.perform(get("/api/v1/endpoints").session(bob))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalItems").value(0));

        // Bob cannot import into Alice's asset
        mockMvc.perform(post("/api/v1/assets/" + assetId + "/openapi/import")
                        .session(bob).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("content", openApi))))
                .andExpect(status().isForbidden());
    }

    private byte[] buildRouteZip() throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            zos.putNextEntry(new ZipEntry("shiro.xml"));
            zos.write("/no-auth/** = anon\n".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();

            zos.putNextEntry(new ZipEntry("AuthController.java"));
            zos.write("""
                    @RestController
                    @RequestMapping("/no-auth")
                    public class AuthController {
                        @PostMapping("/send-otp")
                        public String sendOtp() { return "ok"; }
                    }
                    """.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        return baos.toByteArray();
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
