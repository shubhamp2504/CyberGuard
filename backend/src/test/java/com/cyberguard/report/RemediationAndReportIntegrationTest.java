package com.cyberguard.report;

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
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class RemediationAndReportIntegrationTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private UserRepository userRepository;
    @Autowired private RoleRepository roleRepository;
    @Autowired private PasswordEncoder passwordEncoder;

    @Test
    void commentsRemediationBoardAndPdfCsvReportsWorkWithIsolation() throws Exception {
        String pw = "StrongPass!2026";
        String aliceEmail = uniqueEmail("alice-p6");
        String bobEmail = uniqueEmail("bob-p6");
        seedUser(aliceEmail, "Alice", pw, RoleName.DEVELOPER);
        seedUser(bobEmail, "Bob", pw, RoleName.DEVELOPER);

        MockHttpSession alice = login(aliceEmail, pw);
        MockHttpSession bob = login(bobEmail, pw);

        // Project + authorised asset + ZIP scan
        String projectId = objectMapper.readTree(
                mockMvc.perform(post("/api/v1/projects").session(alice).with(csrf())
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(Map.of(
                                        "name", "ReportPortal-" + UUID.randomUUID().toString().substring(0, 6),
                                        "environmentType", "STAGING"))))
                        .andExpect(status().isCreated())
                        .andReturn().getResponse().getContentAsString()).get("id").asText();

        String assetId = objectMapper.readTree(
                mockMvc.perform(post("/api/v1/projects/" + projectId + "/assets").session(alice).with(csrf())
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(Map.of(
                                        "name", "employer", "assetType", "MODULE",
                                        "canonicalTarget", "unified-portal/employer",
                                        "ownerContact", "sec@example.org",
                                        "allowedTestMethods", List.of("SAST", "SECRETS")))))
                        .andExpect(status().isCreated())
                        .andReturn().getResponse().getContentAsString()).get("id").asText();

        mockMvc.perform(post("/api/v1/assets/" + assetId + "/authorisation").session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "status", "AUTHORISED", "evidenceReference", "CAB-P6", "approvedByName", "Lead"))))
                .andExpect(status().isCreated());

        MockMultipartFile zip = new MockMultipartFile("file", "p6.zip", "application/zip", buildZip());
        String scanId = objectMapper.readTree(
                mockMvc.perform(multipart("/api/v1/assets/" + assetId + "/scans/upload")
                                .file(zip).param("methods", "SAST,SECRETS").session(alice).with(csrf()))
                        .andExpect(status().isAccepted())
                        .andReturn().getResponse().getContentAsString()).get("id").asText();

        // Wait for scan completion
        for (int i = 0; i < 30; i++) {
            JsonNode s = objectMapper.readTree(mockMvc.perform(get("/api/v1/scans/" + scanId).session(alice))
                    .andReturn().getResponse().getContentAsString());
            if (!List.of("QUEUED", "RUNNING").contains(s.get("status").asText())) break;
            Thread.sleep(200);
        }

        JsonNode findings = objectMapper.readTree(
                mockMvc.perform(get("/api/v1/findings").param("scanJobId", scanId).session(alice))
                        .andExpect(status().isOk())
                        .andReturn().getResponse().getContentAsString()).get("items");
        assertThat(findings.size()).isGreaterThanOrEqualTo(1);
        String findingId = findings.get(0).get("id").asText();

        // Add comment & remediation task
        mockMvc.perform(post("/api/v1/findings/" + findingId + "/comments").session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("body", "Rotating credential now."))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.body").value("Rotating credential now."));

        mockMvc.perform(post("/api/v1/findings/" + findingId + "/remediation").session(alice).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "assigneeEmail", aliceEmail,
                                "priority", "P1_CRITICAL",
                                "dueDate", LocalDate.now().plusDays(7).toString(),
                                "notes", "Fix before release"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.priority").value("P1_CRITICAL"));

        // Board visible to Alice, empty for Bob
        mockMvc.perform(get("/api/v1/remediation/board").session(alice))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].findingId").value(findingId));
        mockMvc.perform(get("/api/v1/remediation/board").session(bob))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(0));

        // JSON, CSV, and PDF report exports
        mockMvc.perform(get("/api/v1/reports/" + scanId).session(alice))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findings[0].complianceTags").isArray());

        mockMvc.perform(get("/api/v1/reports/" + scanId).session(bob))
                .andExpect(status().isForbidden());

        byte[] csv = mockMvc.perform(get("/api/v1/reports/" + scanId + "/export/csv").session(alice))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsByteArray();
        assertThat(new String(csv, StandardCharsets.UTF_8)).contains("ComplianceTags").contains("[REDACTED]");

        byte[] pdf = mockMvc.perform(get("/api/v1/reports/" + scanId + "/export/pdf").session(alice))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsByteArray();
        assertThat(new String(pdf, 0, 5, StandardCharsets.US_ASCII)).isEqualTo("%PDF-");
    }

    private byte[] buildZip() throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            zos.putNextEntry(new ZipEntry("sonar-project.properties"));
            String syntheticToken = "sqp_" + "abcdef0123456789abcdef0123456789";
            zos.write(("# token=" + syntheticToken + "\n").getBytes(StandardCharsets.UTF_8));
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
