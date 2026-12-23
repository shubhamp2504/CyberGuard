package com.cyberguard;

import com.cyberguard.common.ApiException;
import com.cyberguard.scan.ScanRateLimiter;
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

import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class HardeningTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private UserRepository userRepository;
    @Autowired private RoleRepository roleRepository;
    @Autowired private PasswordEncoder passwordEncoder;

    @Test
    void securityHeadersIncludePermissionsPolicyAndCrossDomainPolicy() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("Permissions-Policy", "camera=(), microphone=(), geolocation=()"))
                .andExpect(header().string("X-Permitted-Cross-Domain-Policies", "none"));
    }

    @Test
    void retentionPurgeEnforcesAdminRoleAndMinimumWindow() throws Exception {
        String pw = "StrongPass!2026";
        String adminEmail = "admin-p7-" + UUID.randomUUID().toString().substring(0, 6) + "@cyberguard.local";
        String devEmail = "dev-p7-" + UUID.randomUUID().toString().substring(0, 6) + "@cyberguard.local";
        seedUser(adminEmail, RoleName.ADMIN, pw);
        seedUser(devEmail, RoleName.DEVELOPER, pw);

        MockHttpSession dev = login(devEmail, pw);
        MockHttpSession admin = login(adminEmail, pw);

        // DEVELOPER denied
        mockMvc.perform(post("/api/v1/admin/retention/purge").session(dev).with(csrf()))
                .andExpect(status().isForbidden());

        // ADMIN cannot purge below 30 days forensic minimum
        mockMvc.perform(post("/api/v1/admin/retention/purge")
                        .param("olderThanDays", "7").session(admin).with(csrf()))
                .andExpect(status().isBadRequest());

        // ADMIN succeeds with valid retention window
        mockMvc.perform(post("/api/v1/admin/retention/purge")
                        .param("olderThanDays", "180").session(admin).with(csrf()))
                .andExpect(status().isOk());
    }

    @Test
    void scanRateLimiterRejectsBurstAboveThreshold() {
        ScanRateLimiter limiter = new ScanRateLimiter(2, 60);
        limiter.checkAndRecord("u1");
        limiter.checkAndRecord("u1");
        assertThatThrownBy(() -> limiter.checkAndRecord("u1"))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("rate limit");
    }

    private MockHttpSession login(String email, String pw) throws Exception {
        MvcResult r = mockMvc.perform(post("/api/v1/auth/login").with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", email, "password", pw))))
                .andExpect(status().isOk())
                .andReturn();
        return (MockHttpSession) r.getRequest().getSession(false);
    }

    private void seedUser(String email, RoleName roleName, String pw) {
        Role role = roleRepository.findByName(roleName).orElseThrow();
        UserAccount u = new UserAccount(UUID.randomUUID(), email, roleName.name(), passwordEncoder.encode(pw));
        u.addRole(role);
        userRepository.save(u);
    }
}
