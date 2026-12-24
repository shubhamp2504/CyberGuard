package com.cyberguard.releasegate;

import com.cyberguard.common.ApiException;
import com.cyberguard.security.SsrfGuardService;
import com.cyberguard.security.TargetValidationResult;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

@Service
public class SonarQubeClientService {

    private static final Pattern SAFE_PROJECT_KEY = Pattern.compile("^[A-Za-z0-9._:\\-]{1,200}$");
    private static final String METRIC_KEYS =
            "bugs,vulnerabilities,security_hotspots,code_smells,coverage,duplicated_lines_density,ncloc,reliability_rating,security_rating,sqale_rating";

    private final String defaultBaseUrl;
    private final String defaultToken;
    private final boolean allowLocalhost;
    private final SsrfGuardService ssrfGuardService;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;

    public SonarQubeClientService(
            @Value("${cyberguard.sonarqube.base-url:http://127.0.0.1:9000}") String defaultBaseUrl,
            @Value("${cyberguard.sonarqube.token:}") String defaultToken,
            @Value("${cyberguard.sonarqube.allow-localhost:true}") boolean allowLocalhost,
            SsrfGuardService ssrfGuardService,
            ObjectMapper objectMapper
    ) {
        this.defaultBaseUrl = stripTrailingSlash(defaultBaseUrl);
        this.defaultToken = defaultToken == null ? "" : defaultToken.trim();
        this.allowLocalhost = allowLocalhost;
        this.ssrfGuardService = ssrfGuardService;
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(6))
                .build();
    }

    public String getDefaultBaseUrl() {
        return defaultBaseUrl;
    }

    public boolean hasServerToken() {
        return !defaultToken.isBlank();
    }

    public record SonarCondition(String metricKey, String status, String actualValue, String comparator, String errorThreshold) {}

    public record SonarFetchResult(
            String baseUrl,
            String projectKey,
            String qualityGateStatus,
            List<SonarCondition> conditions,
            String conditionsJson,
            Integer bugs,
            Integer vulnerabilities,
            Integer securityHotspots,
            Integer codeSmells,
            Double coverage,
            Double duplicatedLinesDensity,
            Integer ncloc,
            String reliabilityRating,
            String securityRating,
            String sqaleRating,
            boolean measuresAvailable,
            String message
    ) {}

    public SonarFetchResult fetch(String sonarProjectKey, String oneTimeToken) {
        if (sonarProjectKey == null || !SAFE_PROJECT_KEY.matcher(sonarProjectKey.trim()).matches()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Invalid SonarQube project key format.");
        }
        String key = sonarProjectKey.trim();
        String baseUrl = validateBaseUrl(defaultBaseUrl);
        String token = (oneTimeToken != null && !oneTimeToken.isBlank()) ? oneTimeToken.trim() : defaultToken;
        if (token.isBlank()) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "No SonarQube token configured. Provide a one-time token or set CYBERGUARD_SONARQUBE_TOKEN.");
        }

        String authHeader = "Basic " + Base64.getEncoder()
                .encodeToString((token + ":").getBytes(StandardCharsets.UTF_8));
        String encodedKey = URLEncoder.encode(key, StandardCharsets.UTF_8);

        // 1. Quality Gate status
        HttpResponse<String> qgRes = get(baseUrl + "/api/qualitygates/project_status?projectKey=" + encodedKey, authHeader);
        if (qgRes.statusCode() == 401) {
            throw new ApiException(HttpStatus.BAD_GATEWAY, "SonarQube authentication failed (HTTP 401). Check your token.");
        }
        if (qgRes.statusCode() == 404) {
            throw new ApiException(HttpStatus.NOT_FOUND, "SonarQube project key not found: " + key);
        }
        if (qgRes.statusCode() != 200) {
            throw new ApiException(HttpStatus.BAD_GATEWAY,
                    "SonarQube Quality Gate endpoint returned HTTP " + qgRes.statusCode() + ".");
        }

        String qgStatus = "NONE";
        List<SonarCondition> conditions = new ArrayList<>();
        try {
            JsonNode root = objectMapper.readTree(qgRes.body());
            JsonNode ps = root.path("projectStatus");
            qgStatus = ps.path("status").asText("NONE").toUpperCase(Locale.ROOT);
            JsonNode condNode = ps.path("conditions");
            if (condNode.isArray()) {
                for (JsonNode c : condNode) {
                    conditions.add(new SonarCondition(
                            c.path("metricKey").asText(""),
                            c.path("status").asText(""),
                            c.path("actualValue").asText(""),
                            c.path("comparator").asText(""),
                            c.path("errorThreshold").asText("")
                    ));
                }
            }
        } catch (Exception ex) {
            throw new ApiException(HttpStatus.BAD_GATEWAY, "Could not parse SonarQube Quality Gate JSON.");
        }

        String conditionsJson;
        try {
            conditionsJson = objectMapper.writeValueAsString(conditions);
            if (conditionsJson.length() > 3950) {
                conditionsJson = "[]";
            }
        } catch (Exception ex) {
            conditionsJson = "[]";
        }

        // 2. Measures (optional if token is a project analysis token `sqp_` which gets 403 on measures)
        Integer bugs = null, vulns = null, hotspots = null, smells = null, ncloc = null;
        Double coverage = null, dupDensity = null;
        String relRating = null, secRating = null, sqaleRating = null;
        boolean measuresAvailable = false;
        String message = "Synced Quality Gate and metrics from SonarQube.";

        HttpResponse<String> mRes = get(
                baseUrl + "/api/measures/component?component=" + encodedKey + "&metricKeys=" + METRIC_KEYS,
                authHeader
        );
        if (mRes.statusCode() == 200) {
            try {
                JsonNode measures = objectMapper.readTree(mRes.body()).path("component").path("measures");
                Map<String, String> map = new HashMap<>();
                if (measures.isArray()) {
                    for (JsonNode m : measures) {
                        map.put(m.path("metric").asText(""), m.path("value").asText(null));
                    }
                }
                bugs = parseInt(map.get("bugs"));
                vulns = parseInt(map.get("vulnerabilities"));
                hotspots = parseInt(map.get("security_hotspots"));
                smells = parseInt(map.get("code_smells"));
                ncloc = parseInt(map.get("ncloc"));
                coverage = parseDouble(map.get("coverage"));
                dupDensity = parseDouble(map.get("duplicated_lines_density"));
                relRating = ratingLetter(map.get("reliability_rating"));
                secRating = ratingLetter(map.get("security_rating"));
                sqaleRating = ratingLetter(map.get("sqale_rating"));
                measuresAvailable = true;
            } catch (Exception ex) {
                message = "Quality Gate synced, but SonarQube measures JSON could not be parsed.";
            }
        } else if (mRes.statusCode() == 403) {
            message = "Quality Gate synced. Full metrics (bugs/vulnerabilities/coverage) returned 403 — use a read-only SonarQube User Token (squ_...) instead of a project analysis token (sqp_...).";
        } else {
            message = "Quality Gate synced. Measures endpoint returned HTTP " + mRes.statusCode() + ".";
        }

        return new SonarFetchResult(
                baseUrl, key, qgStatus, conditions, conditionsJson,
                bugs, vulns, hotspots, smells, coverage, dupDensity, ncloc,
                relRating, secRating, sqaleRating, measuresAvailable, message
        );
    }

    private String validateBaseUrl(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "SonarQube server URL is not configured.");
        }
        URI uri;
        try {
            uri = URI.create(raw.trim());
        } catch (IllegalArgumentException ex) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Invalid SonarQube server URL.");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "SonarQube URL must use http or https.");
        }
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        boolean isLocal = host.equals("localhost") || host.equals("127.0.0.1") || host.equals("::1");
        if (isLocal) {
            if (!allowLocalhost) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "Localhost SonarQube connections are disabled.");
            }
            return stripTrailingSlash(raw);
        }
        TargetValidationResult check = ssrfGuardService.validateNetworkTarget(raw);
        if (!check.allowed()) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "SonarQube host blocked by SSRF guard: " + String.join("; ", check.reasons()));
        }
        return stripTrailingSlash(raw);
    }

    private HttpResponse<String> get(String url, String authHeader) {
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                    .header("Authorization", authHeader)
                    .header("Accept", "application/json")
                    .timeout(Duration.ofSeconds(10))
                    .GET()
                    .build();
            return httpClient.send(req, HttpResponse.BodyHandlers.ofString());
        } catch (Exception ex) {
            throw new ApiException(HttpStatus.BAD_GATEWAY,
                    "Could not reach SonarQube server at " + defaultBaseUrl + ". Confirm it is running and reachable.");
        }
    }

    private String stripTrailingSlash(String s) {
        if (s == null) return "";
        String t = s.trim();
        while (t.endsWith("/")) t = t.substring(0, t.length() - 1);
        return t;
    }

    private Integer parseInt(String v) {
        if (v == null || v.isBlank()) return null;
        try { return Integer.parseInt(v.trim()); } catch (NumberFormatException e) { return null; }
    }

    private Double parseDouble(String v) {
        if (v == null || v.isBlank()) return null;
        try { return Math.round(Double.parseDouble(v.trim()) * 10.0) / 10.0; } catch (NumberFormatException e) { return null; }
    }

    private String ratingLetter(String num) {
        if (num == null) return null;
        return switch (num.trim()) {
            case "1.0", "1" -> "A";
            case "2.0", "2" -> "B";
            case "3.0", "3" -> "C";
            case "4.0", "4" -> "D";
            case "5.0", "5" -> "E";
            default -> num;
        };
    }
}
