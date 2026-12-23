package com.cyberguard.webscan;

import com.cyberguard.finding.FindingConfidence;
import com.cyberguard.finding.FindingSeverity;
import com.cyberguard.scan.ExecutionStatus;
import com.cyberguard.scanner.NormalizedFinding;
import com.cyberguard.scanner.ScannerExecutionResult;
import com.cyberguard.scanner.ScannerStatusResponse;
import com.cyberguard.security.SsrfGuardService;
import com.cyberguard.security.TargetValidationResult;
import org.springframework.stereotype.Service;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSession;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;

@Service
public class PassiveWebScannerService {

    public static final String TOOL_NAME = "CYBERGUARD_PASSIVE_WEB";
    private static final String VERSION = "1.0.0";
    private static final int MAX_REDIRECTS = 3;
    private static final int CONNECT_TIMEOUT_MS = 5000;
    private static final int READ_TIMEOUT_MS = 8000;
    private static final Set<Integer> REDIRECT_CODES = Set.of(301, 302, 303, 307, 308);

    private final SsrfGuardService ssrfGuardService;

    public PassiveWebScannerService(SsrfGuardService ssrfGuardService) {
        this.ssrfGuardService = ssrfGuardService;
    }

    public ScannerStatusResponse checkAvailability() {
        return new ScannerStatusResponse(
                TOOL_NAME,
                "Passive HTTP/HTTPS/TLS, security header, cookie attribute, CORS, and info-disclosure checks",
                List.of("PASSIVE_WEB"),
                true,
                VERSION,
                "Built-in passive web engine available (read-only GET requests, SSRF-revalidated per redirect)."
        );
    }

    public ScannerExecutionResult assess(String targetUrl, BooleanSupplier isCancelled) {
        long start = System.currentTimeMillis();
        List<NormalizedFinding> findings = new ArrayList<>();

        if (isCancelled.getAsBoolean()) {
            return new ScannerExecutionResult(TOOL_NAME, VERSION, ExecutionStatus.CANCELLED,
                    "Cancelled before connecting.", 0, findings);
        }

        String currentUrl = targetUrl;
        boolean initialWasHttp = currentUrl.toLowerCase(Locale.ROOT).startsWith("http://");
        boolean redirectedToHttps = false;
        int hops = 0;

        try {
            while (hops <= MAX_REDIRECTS) {
                if (isCancelled.getAsBoolean()) {
                    return new ScannerExecutionResult(TOOL_NAME, VERSION, ExecutionStatus.CANCELLED,
                            "Cancelled during passive check.", System.currentTimeMillis() - start, findings);
                }

                // Re-validate SSRF + DNS + allowlist on EVERY hop before opening connection!
                TargetValidationResult validation = ssrfGuardService.validateNetworkTarget(currentUrl);
                if (!validation.allowed()) {
                    return new ScannerExecutionResult(
                            TOOL_NAME, VERSION, ExecutionStatus.FAILED,
                            "Blocked by SSRF guard on hop " + hops + ": " + String.join("; ", validation.reasons()),
                            System.currentTimeMillis() - start, findings
                    );
                }

                HttpURLConnection conn = openSafeConnection(validation.normalizedTarget());
                try {
                    int statusCode = conn.getResponseCode();
                    Map<String, List<String>> headers = conn.getHeaderFields();

                    if (REDIRECT_CODES.contains(statusCode)) {
                        String location = firstHeader(headers, "Location");
                        if (location == null || location.isBlank()) {
                            inspectResponse(validation.normalizedTarget(), statusCode, headers, conn,
                                    initialWasHttp, redirectedToHttps, findings);
                            break;
                        }
                        URI nextUri = URI.create(validation.normalizedTarget()).resolve(location.trim());
                        String nextUrl = nextUri.toString();
                        if (currentUrl.startsWith("http://") && nextUrl.startsWith("https://")) {
                            redirectedToHttps = true;
                        }
                        currentUrl = nextUrl;
                        hops++;
                        if (hops > MAX_REDIRECTS) {
                            findings.add(new NormalizedFinding(
                                    TOOL_NAME, "CG-WEB-TOO-MANY-REDIRECTS",
                                    "Redirect chain exceeded " + MAX_REDIRECTS + " hops",
                                    "Stopped following redirects after reaching passive check limit.",
                                    "WEB_CONFIG", FindingSeverity.INFORMATIONAL, FindingConfidence.MEDIUM,
                                    currentUrl, null, "Last status: HTTP " + statusCode,
                                    "Long redirect chains degrade reliability and complicate transport security verification.",
                                    "Simplify redirect rules so clients land on the canonical HTTPS URL in one hop.",
                                    null
                            ));
                        }
                        continue;
                    }

                    inspectResponse(validation.normalizedTarget(), statusCode, headers, conn,
                            initialWasHttp, redirectedToHttps, findings);

                    return new ScannerExecutionResult(
                            TOOL_NAME, VERSION, ExecutionStatus.COMPLETED,
                            "Assessed " + validation.normalizedTarget() + " (HTTP " + statusCode
                                    + ", hops=" + hops + "); findings=" + findings.size(),
                            System.currentTimeMillis() - start, findings
                    );
                } finally {
                    conn.disconnect();
                }
            }

            return new ScannerExecutionResult(
                    TOOL_NAME, VERSION, ExecutionStatus.COMPLETED,
                    "Completed passive assessment (redirect limit reached); findings=" + findings.size(),
                    System.currentTimeMillis() - start, findings
            );
        } catch (IOException ex) {
            return new ScannerExecutionResult(
                    TOOL_NAME, VERSION, ExecutionStatus.FAILED,
                    "Passive connection failed safely: " + ex.getMessage(),
                    System.currentTimeMillis() - start, findings
            );
        }
    }

    private HttpURLConnection openSafeConnection(String normalizedUrl) throws IOException {
        URL url = URI.create(normalizedUrl).toURL();
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setInstanceFollowRedirects(false); // CRITICAL: prevent automatic redirect SSRF bypass!
        conn.setRequestMethod("GET");
        conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
        conn.setReadTimeout(READ_TIMEOUT_MS);
        conn.setRequestProperty("User-Agent", "CyberGuard-Passive-Scanner/1.0 (authorised defensive check)");
        return conn;
    }

    private void inspectResponse(String finalUrl, int statusCode, Map<String, List<String>> headers,
                                 HttpURLConnection conn, boolean initialWasHttp, boolean redirectedToHttps,
                                 List<NormalizedFinding> findings) {
        boolean isHttps = finalUrl.toLowerCase(Locale.ROOT).startsWith("https://");

        if (!isHttps) {
            findings.add(new NormalizedFinding(
                    TOOL_NAME, "CG-WEB-NO-HTTPS",
                    "Target served over plaintext HTTP",
                    "Final response was delivered over unencrypted HTTP (status " + statusCode + ").",
                    "TRANSPORT_TLS", FindingSeverity.HIGH, FindingConfidence.HIGH,
                    finalUrl, null, "Scheme: http:// (HTTP " + statusCode + ")",
                    "Traffic, session cookies, and credentials can be intercepted or tampered with on the network.",
                    "Enable TLS with a valid certificate and redirect all HTTP requests to HTTPS.",
                    "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"
            ));
        } else if (initialWasHttp && !redirectedToHttps) {
            findings.add(new NormalizedFinding(
                    TOOL_NAME, "CG-WEB-NO-HTTPS-REDIRECT",
                    "HTTP did not redirect to HTTPS directly",
                    "Verify that plaintext HTTP listeners enforce a 301/308 redirect to HTTPS.",
                    "TRANSPORT_TLS", FindingSeverity.MEDIUM, FindingConfidence.MEDIUM,
                    finalUrl, null, "Initial scheme http:// -> final https:// without direct redirect flag",
                    "Users typing bare hostnames may briefly connect over plaintext HTTP.",
                    "Configure a single-hop 301/308 redirect from HTTP to HTTPS.",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"
            ));
        }

        if (isHttps && conn instanceof HttpsURLConnection httpsConn) {
            inspectTls(finalUrl, httpsConn, findings);
        }

        if (isHttps && firstHeader(headers, "Strict-Transport-Security") == null) {
            addHeaderFinding(findings, finalUrl, "CG-WEB-MISSING-HSTS",
                    "Missing Strict-Transport-Security (HSTS) header", FindingSeverity.MEDIUM,
                    "Browsers are not instructed to enforce HTTPS-only connections.",
                    "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.");
        }
        String csp = firstHeader(headers, "Content-Security-Policy");
        if (csp == null) {
            addHeaderFinding(findings, finalUrl, "CG-WEB-MISSING-CSP",
                    "Missing Content-Security-Policy (CSP) header", FindingSeverity.MEDIUM,
                    "Lack of CSP removes an important defense-in-depth layer against XSS and clickjacking.",
                    "Deploy a tailored Content-Security-Policy header (starting in Report-Only mode if needed).");
        }
        String xcto = firstHeader(headers, "X-Content-Type-Options");
        if (xcto == null || !xcto.equalsIgnoreCase("nosniff")) {
            addHeaderFinding(findings, finalUrl, "CG-WEB-MISSING-XCTO",
                    "Missing or weak X-Content-Type-Options header", FindingSeverity.LOW,
                    "Browsers may MIME-sniff responses into executable content types.",
                    "Set X-Content-Type-Options: nosniff.");
        }
        if (firstHeader(headers, "Referrer-Policy") == null) {
            addHeaderFinding(findings, finalUrl, "CG-WEB-MISSING-REFERRER-POLICY",
                    "Missing Referrer-Policy header", FindingSeverity.LOW,
                    "Sensitive query paths or tokens could leak in Referer headers on outbound navigations.",
                    "Set Referrer-Policy: strict-origin-when-cross-origin.");
        }
        boolean hasFrameAncestors = csp != null && csp.toLowerCase(Locale.ROOT).contains("frame-ancestors");
        if (!hasFrameAncestors && firstHeader(headers, "X-Frame-Options") == null) {
            addHeaderFinding(findings, finalUrl, "CG-WEB-MISSING-FRAME-PROTECTION",
                    "Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)", FindingSeverity.MEDIUM,
                    "Pages may be embedded in hostile iframes for UI redressing (clickjacking).",
                    "Set X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors.");
        }

        // Cookies (mask values strictly!)
        inspectCookies(finalUrl, headers, isHttps, findings);

        // CORS
        String acao = firstHeader(headers, "Access-Control-Allow-Origin");
        String acac = firstHeader(headers, "Access-Control-Allow-Credentials");
        if ("*".equals(acao) && "true".equalsIgnoreCase(acac)) {
            findings.add(new NormalizedFinding(
                    TOOL_NAME, "CG-WEB-CORS-WILDCARD-CREDENTIALS",
                    "Overly permissive CORS configuration (* with credentials)",
                    "Response combines Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true.",
                    "WEB_CORS", FindingSeverity.HIGH, FindingConfidence.HIGH,
                    finalUrl, null,
                    "Access-Control-Allow-Origin: * | Access-Control-Allow-Credentials: true",
                    "Overly permissive CORS policies may weaken cross-origin read isolation.",
                    "Replace wildcard origins with an explicit allowlist of trusted origins.",
                    "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"
            ));
        } else if ("*".equals(acao)) {
            findings.add(new NormalizedFinding(
                    TOOL_NAME, "CG-WEB-CORS-WILDCARD",
                    "Wildcard Access-Control-Allow-Origin header",
                    "Response allows cross-origin reads from any origin (*). Acceptable only for public non-sensitive resources.",
                    "WEB_CORS", FindingSeverity.LOW, FindingConfidence.MEDIUM,
                    finalUrl, null, "Access-Control-Allow-Origin: *",
                    "Any website can read this response if it is intentionally or accidentally exposed.",
                    "Restrict Access-Control-Allow-Origin to trusted origins for authenticated or internal APIs.",
                    "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"
            ));
        }

        // Server / tech stack disclosure
        for (String h : List.of("Server", "X-Powered-By", "X-AspNet-Version")) {
            String val = firstHeader(headers, h);
            if (val != null && !val.isBlank()) {
                findings.add(new NormalizedFinding(
                        TOOL_NAME, "CG-WEB-INFO-DISCLOSURE",
                        "Technology disclosure via " + h + " header",
                        "Response advertises server/framework details in the " + h + " header.",
                        "INFO_DISCLOSURE", FindingSeverity.LOW, FindingConfidence.HIGH,
                        finalUrl, null, h + ": " + val,
                        "Version disclosure assists attackers with targeted reconnaissance.",
                        "Suppress or strip the " + h + " header at the application server or reverse proxy.",
                        "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"
                ));
            }
        }

        // Rate-limit header observation (honestly framed as observation only!)
        boolean hasRateLimitHeader = firstHeader(headers, "X-RateLimit-Limit") != null
                || firstHeader(headers, "RateLimit-Limit") != null
                || firstHeader(headers, "Retry-After") != null;
        if (!hasRateLimitHeader) {
            findings.add(new NormalizedFinding(
                    TOOL_NAME, "CG-WEB-NO-RATELIMIT-HEADER",
                    "Observation: No rate-limit response headers detected",
                    "No X-RateLimit-Limit / RateLimit-Limit / Retry-After header was observed. This does NOT prove rate limiting is absent (it may be enforced upstream silently).",
                    "API_OBSERVATION", FindingSeverity.INFORMATIONAL, FindingConfidence.LOW,
                    finalUrl, null, "Headers absent on passive GET response.",
                    "Informational only — confirm rate-limiting controls in gateway/WAF configuration.",
                    "Document and verify rate-limiting rules on authentication and state-changing endpoints.",
                    "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"
            ));
        }
    }

    private void inspectTls(String finalUrl, HttpsURLConnection httpsConn, List<NormalizedFinding> findings) {
        try {
            SSLSession session = httpsConn.getSSLSession().orElse(null);
            if (session == null) return;
            String proto = session.getProtocol();
            if ("TLSv1".equalsIgnoreCase(proto) || "TLSv1.1".equalsIgnoreCase(proto)) {
                findings.add(new NormalizedFinding(
                        TOOL_NAME, "CG-TLS-LEGACY-PROTOCOL",
                        "Deprecated TLS protocol negotiated: " + proto,
                        "Server negotiated a deprecated TLS version.",
                        "TRANSPORT_TLS", FindingSeverity.HIGH, FindingConfidence.HIGH,
                        finalUrl, null, "Negotiated protocol: " + proto,
                        "Legacy TLS versions suffer from known cryptographic weaknesses.",
                        "Disable TLS 1.0 and 1.1; enforce TLS 1.2 and TLS 1.3.",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"
                ));
            }
            Certificate[] certs = session.getPeerCertificates();
            if (certs.length > 0 && certs[0] instanceof X509Certificate x509) {
                Instant notAfter = x509.getNotAfter().toInstant();
                long daysLeft = ChronoUnit.DAYS.between(Instant.now(), notAfter);
                if (daysLeft < 30) {
                    findings.add(new NormalizedFinding(
                            TOOL_NAME, "CG-TLS-CERT-EXPIRING",
                            "TLS certificate expiring soon (" + daysLeft + " days remaining)",
                            "Leaf certificate expires on " + notAfter + ".",
                            "TRANSPORT_TLS", daysLeft < 7 ? FindingSeverity.HIGH : FindingSeverity.MEDIUM,
                            FindingConfidence.HIGH, finalUrl, null,
                            "Subject=" + x509.getSubjectX500Principal().getName() + " | Expires=" + notAfter,
                            "An expired certificate causes outages and trains users to bypass TLS warnings.",
                            "Renew and rotate the TLS certificate before expiration and automate monitoring.",
                            null
                    ));
                }
            }
        } catch (Exception ignored) {
            // Do not fail whole passive scan if SSLSession metadata is unavailable.
        }
    }

    private void inspectCookies(String finalUrl, Map<String, List<String>> headers,
                                boolean isHttps, List<NormalizedFinding> findings) {
        List<String> setCookies = headerValues(headers, "Set-Cookie");
        for (String rawCookie : setCookies) {
            if (rawCookie == null || rawCookie.isBlank()) continue;
            String[] parts = rawCookie.split(";");
            String namePair = parts[0].trim();
            int eq = namePair.indexOf('=');
            String cookieName = eq > 0 ? namePair.substring(0, eq).trim() : namePair;
            String lower = rawCookie.toLowerCase(Locale.ROOT);

            List<String> missing = new ArrayList<>();
            if (!lower.contains("; httponly") && !lower.contains(";httponly")) missing.add("HttpOnly");
            if (isHttps && !lower.contains("; secure") && !lower.contains(";secure")) missing.add("Secure");
            if (!lower.contains("samesite=")) missing.add("SameSite");

            if (!missing.isEmpty()) {
                findings.add(new NormalizedFinding(
                        TOOL_NAME, "CG-WEB-COOKIE-ATTRIBUTES",
                        "Cookie '" + cookieName + "' missing attributes: " + String.join(", ", missing),
                        "Set-Cookie header omitted recommended defensive cookie flags (cookie value redacted).",
                        "WEB_COOKIES", FindingSeverity.MEDIUM, FindingConfidence.HIGH,
                        finalUrl, null,
                        cookieName + "=[REDACTED]; missing=" + String.join(",", missing),
                        "Missing Secure/HttpOnly/SameSite increases exposure to session theft, XSS cookie access, or CSRF.",
                        "Set HttpOnly, Secure (over HTTPS), and SameSite=Lax or Strict on session cookies.",
                        "https://owasp.org/www-community/controls/SecureCookieAttribute"
                ));
            }
        }
    }

    private void addHeaderFinding(List<NormalizedFinding> findings, String url, String ruleId,
                                  String title, FindingSeverity severity, String impact, String remediation) {
        findings.add(new NormalizedFinding(
                TOOL_NAME, ruleId, title, title + " on passive HTTP GET response.",
                "WEB_HEADERS", severity, FindingConfidence.HIGH,
                url, null, "Header absent or non-conforming.", impact, remediation,
                "https://owasp.org/www-project-secure-headers/"
        ));
    }

    private String firstHeader(Map<String, List<String>> headers, String name) {
        List<String> vals = headerValues(headers, name);
        return vals.isEmpty() ? null : vals.get(0);
    }

    private List<String> headerValues(Map<String, List<String>> headers, String name) {
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(name)) {
                return entry.getValue() == null ? List.of() : entry.getValue();
            }
        }
        return List.of();
    }
}
