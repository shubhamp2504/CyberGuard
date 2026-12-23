package com.cyberguard.webscan;

import com.cyberguard.scan.ExecutionStatus;
import com.cyberguard.scanner.NormalizedFinding;
import com.cyberguard.scanner.ScannerExecutionResult;
import com.cyberguard.security.SsrfGuardService;
import com.cyberguard.security.TargetValidationResult;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class PassiveWebScannerTest {

    private HttpServer server;
    private int port;
    private SsrfGuardService ssrfGuard;
    private PassiveWebScannerService scanner;

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        port = server.getAddress().getPort();

        server.createContext("/app", exchange -> {
            exchange.getResponseHeaders().add("Server", "Apache/2.4.1");
            exchange.getResponseHeaders().add("Set-Cookie", "ESTJSESSIONID=SuperSecretCookieValue999; Path=/");
            exchange.getResponseHeaders().add("Access-Control-Allow-Origin", "*");
            exchange.getResponseHeaders().add("Access-Control-Allow-Credentials", "true");
            byte[] body = "<html>ok</html>".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });

        server.createContext("/redir-evil", exchange -> {
            exchange.getResponseHeaders().add("Location", "http://169.254.169.254/latest/meta-data/");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        server.start();

        ssrfGuard = mock(SsrfGuardService.class);
        when(ssrfGuard.validateNetworkTarget("http://127.0.0.1:" + port + "/app"))
                .thenReturn(new TargetValidationResult(true, "http://127.0.0.1:" + port + "/app",
                        "127.0.0.1", List.of("127.0.0.1"), true, "127.0.0.1/32", List.of("Allowlisted")));
        when(ssrfGuard.validateNetworkTarget("http://127.0.0.1:" + port + "/redir-evil"))
                .thenReturn(new TargetValidationResult(true, "http://127.0.0.1:" + port + "/redir-evil",
                        "127.0.0.1", List.of("127.0.0.1"), true, "127.0.0.1/32", List.of("Allowlisted")));
        when(ssrfGuard.validateNetworkTarget(contains("169.254.169.254")))
                .thenReturn(new TargetValidationResult(false, null, "169.254.169.254",
                        List.of("169.254.169.254"), false, null, List.of("Cloud metadata blocked")));

        scanner = new PassiveWebScannerService(ssrfGuard);
    }

    @AfterEach
    void tearDown() {
        if (server != null) server.stop(0);
    }

    @Test
    void detectsPassiveIssuesAndRedactsCookieValues() {
        ScannerExecutionResult result = scanner.assess("http://127.0.0.1:" + port + "/app", () -> false);

        assertThat(result.status()).isEqualTo(ExecutionStatus.COMPLETED);
        assertThat(result.findings()).extracting(NormalizedFinding::ruleId).contains(
                "CG-WEB-NO-HTTPS",
                "CG-WEB-MISSING-CSP",
                "CG-WEB-MISSING-XCTO",
                "CG-WEB-MISSING-REFERRER-POLICY",
                "CG-WEB-MISSING-FRAME-PROTECTION",
                "CG-WEB-COOKIE-ATTRIBUTES",
                "CG-WEB-CORS-WILDCARD-CREDENTIALS",
                "CG-WEB-INFO-DISCLOSURE",
                "CG-WEB-NO-RATELIMIT-HEADER"
        );
        for (NormalizedFinding f : result.findings()) {
            assertThat(f.redactedEvidence()).doesNotContain("SuperSecretCookieValue999");
        }
    }

    @Test
    void blocksSsrfRedirectToCloudMetadata() {
        ScannerExecutionResult result = scanner.assess("http://127.0.0.1:" + port + "/redir-evil", () -> false);

        assertThat(result.status()).isEqualTo(ExecutionStatus.FAILED);
        assertThat(result.message()).contains("Blocked by SSRF guard");
    }
}
