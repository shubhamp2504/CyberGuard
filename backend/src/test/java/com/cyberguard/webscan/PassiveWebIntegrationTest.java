package com.cyberguard.webscan;

import com.cyberguard.user.Role;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.RoleRepository;
import com.cyberguard.user.UserAccount;
import com.cyberguard.user.UserRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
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

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class PassiveWebIntegrationTest {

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

    private HttpServer localTrainingApp;
    private int port;

    @BeforeEach
    void startServer() throws Exception {
        localTrainingApp = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        port = localTrainingApp.getAddress().getPort();
        localTrainingApp.createContext("/training", exchange -> {
            exchange.getResponseHeaders().add("Set-Cookie", "SID=SecretTrainingCookie123; Path=/");
            exchange.getResponseHeaders().add("X-Powered-By", "LegacyServlet/3.0");
            byte[] body = "<html>training</html>".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        localTrainingApp.start();
    }

    @AfterEach
    void stopServer() {
        if (localTrainingApp != null) localTrainingApp.stop(0);
    }

    @Test
    void passiveWebScanRespectsAllowlistAndPersistsRedactedFindings() throws Exception {
        String pw = "StrongPass!2026";
        String adminEmail = "admin-p5-" + UUID.randomUUID().toString().substring(0, 8) + "@cyberguard.local";
        Role adminRole = roleRepository.findByName(RoleName.ADMIN).orElseThrow();
        UserAccount admin = new UserAccount(UUID.randomUUID(), adminEmail, "Admin P5", passwordEncoder.encode(pw));
        admin.addRole(adminRole);
        userRepository.save(admin);

        MockHttpSession session = login(adminEmail, pw);

        MvcResult projRes = mockMvc.perform(post("/api/v1/projects")
                        .session(session).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "WebTraining-" + UUID.randomUUID().toString().substring(0, 6),
                                "environmentType", "LAB"
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String projectId = objectMapper.readTree(projRes.getResponse().getContentAsString()).get("id").asText();

        MvcResult assetRes = mockMvc.perform(post("/api/v1/projects/" + projectId + "/assets")
                        .session(session).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "Training Web App",
                                "assetType", "WEBSITE",
                                "canonicalTarget", "http://127.0.0.1:" + port + "/training",
                                "ownerContact", "lab@example.org",
                                "allowedTestMethods", List.of("PASSIVE_WEB")
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String assetId = objectMapper.readTree(assetRes.getResponse().getContentAsString()).get("id").asText();

        // Authorise asset
        mockMvc.perform(post("/api/v1/assets/" + assetId + "/authorisation")
                        .session(session).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "status", "AUTHORISED",
                                "evidenceReference", "LAB-P5-01",
                                "approvedByName", "Admin"
                        ))))
                .andExpect(status().isCreated());

        // Blocked by SSRF guard before allowlist
        mockMvc.perform(post("/api/v1/assets/" + assetId + "/scans/passive-web")
                        .session(session).with(csrf()))
                .andExpect(status().isForbidden());

        // Allowlist 127.0.0.1/32 for local lab test
        MvcResult alRes = mockMvc.perform(post("/api/v1/admin/allowlist")
                        .session(session).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "hostOrCidr", "127.0.0.1/32",
                                "entryType", "CIDR",
                                "authorisationReference", "LAB-ALLOW-P5",
                                "justification", "Local training app passive check",
                                "expiresAt", Instant.now().plus(1, ChronoUnit.DAYS).toString()
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String allowId = objectMapper.readTree(alRes.getResponse().getContentAsString()).get("id").asText();

        try {
            MvcResult scanRes = mockMvc.perform(post("/api/v1/assets/" + assetId + "/scans/passive-web")
                            .session(session).with(csrf()))
                    .andExpect(status().isAccepted())
                    .andReturn();
            String scanId = objectMapper.readTree(scanRes.getResponse().getContentAsString()).get("id").asText();

            JsonNode detail = null;
            for (int i = 0; i < 30; i++) {
                MvcResult poll = mockMvc.perform(get("/api/v1/scans/" + scanId).session(session))
                        .andExpect(status().isOk())
                        .andReturn();
                detail = objectMapper.readTree(poll.getResponse().getContentAsString());
                String st = detail.get("status").asText();
                if (!st.equals("QUEUED") && !st.equals("RUNNING")) break;
                Thread.sleep(250);
            }
            assertThat(detail).isNotNull();
            assertThat(detail.get("status").asText()).isIn("COMPLETED", "PARTIAL");
            assertThat(detail.get("totalFindings").asInt()).isGreaterThanOrEqualTo(5);

            String findingsJson = mockMvc.perform(get("/api/v1/findings")
                            .param("scanJobId", scanId).session(session))
                    .andExpect(status().isOk())
                    .andReturn().getResponse().getContentAsString();
            assertThat(findingsJson).doesNotContain("SecretTrainingCookie123");
            assertThat(findingsJson).contains("CG-WEB-COOKIE-ATTRIBUTES");
        } finally {
            mockMvc.perform(delete("/api/v1/admin/allowlist/" + allowId).session(session).with(csrf()))
                    .andExpect(status().isNoContent());
        }
    }

    private MockHttpSession login(String email, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/auth/login").with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", email, "password", password))))
                .andExpect(status().isOk())
                .andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }
}
