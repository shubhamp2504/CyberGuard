package com.cyberguard;

import com.cyberguard.user.Role;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.RoleRepository;
import com.cyberguard.user.UserAccount;
import com.cyberguard.user.UserRepository;
import com.fasterxml.jackson.databind.JsonNode;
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
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ScanAndFindingIntegrationTest {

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
    void zipScanRunsRespectsSafetyGatePersistsRedactedFindingsAndEnforcesIsolation() throws Exception {
        String pw = "StrongPass!2026";
        String aliceEmail = uniqueEmail("alice-p3");
        String bobEmail = uniqueEmail("bob-p3");
        seedUser(aliceEmail, "Alice", pw, RoleName.DEVELOPER);
        seedUser(bobEmail, "Bob", pw, RoleName.DEVELOPER);

        MockHttpSession alice = login(aliceEmail, pw);
        MockHttpSession bob = login(bobEmail, pw);

        // Create project + asset (starts PENDING)
        MvcResult projRes = mockMvc.perform(post("/api/v1/projects")
                        .session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "ScanDemo-" + UUID.randomUUID().toString().substring(0, 6),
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
                                "ownerContact", "team@example.org",
                                "allowedTestMethods", List.of("SAST", "SECRETS", "SCA")
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String assetId = objectMapper.readTree(assetRes.getResponse().getContentAsString()).get("id").asText();

        String fakeToken = "sqp_" + "9876543210fedcba9876543210fedcba";
        MockMultipartFile zipFile = new MockMultipartFile(
                "file",
                "sample.zip",
                "application/zip",
                buildSampleZip(fakeToken)
        );

        // Blocked while PENDING
        mockMvc.perform(multipart("/api/v1/assets/" + assetId + "/scans/upload")
                        .file(zipFile)
                        .param("methods", "SAST,SECRETS")
                        .session(alice).with(csrf()))
                .andExpect(status().isForbidden());

        // Authorise asset
        mockMvc.perform(post("/api/v1/assets/" + assetId + "/authorisation")
                        .session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "status", "AUTHORISED",
                                "evidenceReference", "CAB-P3-001",
                                "approvedByName", "Security Lead"
                        ))))
                .andExpect(status().isCreated());

        // Trigger ZIP scan -> 202 Accepted
        MvcResult scanRes = mockMvc.perform(multipart("/api/v1/assets/" + assetId + "/scans/upload")
                        .file(zipFile)
                        .param("methods", "SAST,SECRETS")
                        .session(alice).with(csrf()))
                .andExpect(status().isAccepted())
                .andReturn();
        String scanId = objectMapper.readTree(scanRes.getResponse().getContentAsString()).get("id").asText();

        // Wait up to 15s for async worker to finish
        JsonNode detail = null;
        for (int i = 0; i < 30; i++) {
            MvcResult poll = mockMvc.perform(get("/api/v1/scans/" + scanId).session(alice))
                    .andExpect(status().isOk())
                    .andReturn();
            detail = objectMapper.readTree(poll.getResponse().getContentAsString());
            String st = detail.get("status").asText();
            if (!st.equals("QUEUED") && !st.equals("RUNNING")) {
                break;
            }
            Thread.sleep(250);
        }

        assertThat(detail).isNotNull();
        assertThat(detail.get("status").asText()).isIn("COMPLETED", "PARTIAL");
        assertThat(detail.get("totalFindings").asInt()).isGreaterThanOrEqualTo(2);

        // Fetch findings & confirm redaction
        MvcResult findingsRes = mockMvc.perform(get("/api/v1/findings")
                        .param("scanJobId", scanId)
                        .session(alice))
                .andExpect(status().isOk())
                .andReturn();
        String rawBody = findingsRes.getResponse().getContentAsString();
        assertThat(rawBody).doesNotContain(fakeToken);
        JsonNode items = objectMapper.readTree(rawBody).get("items");
        assertThat(items.size()).isGreaterThanOrEqualTo(2);
        String findingId = items.get(0).get("id").asText();

        // Cross-project isolation: Bob cannot view Alice's scan or findings
        mockMvc.perform(get("/api/v1/scans/" + scanId).session(bob))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/findings/" + findingId).session(bob))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/findings").session(bob))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalItems").value(0));

        // Update finding status
        mockMvc.perform(patch("/api/v1/findings/" + findingId)
                        .session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("status", "IN_PROGRESS"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("IN_PROGRESS"));

        // Dashboard shows real completed scan & open findings
        mockMvc.perform(get("/api/v1/dashboard/summary").session(alice))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.completedScans").value(1));
    }

    private byte[] buildSampleZip(String fakeToken) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            zos.putNextEntry(new ZipEntry("sonar-project.properties"));
            zos.write(("# token=" + fakeToken + "\n").getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();

            zos.putNextEntry(new ZipEntry("web.xml"));
            zos.write("<param-value>dev</param-value>\n".getBytes(StandardCharsets.UTF_8));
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
