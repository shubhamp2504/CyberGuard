package com.cyberguard.endpoint;

import com.cyberguard.common.ApiException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

@Component
public class OpenApiImportParser {

    private static final Set<String> HTTP_METHODS = Set.of(
            "get", "post", "put", "patch", "delete", "options", "head"
    );
    private static final Pattern PATH_PARAM_PATTERN = Pattern.compile("\\{[^/]+}");
    private static final ObjectMapper JSON_MAPPER = new ObjectMapper();

    @SuppressWarnings("unchecked")
    public List<DiscoveredEndpoint> parse(String rawContent, String sourceLabel) {
        if (rawContent == null || rawContent.isBlank()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "OpenAPI document cannot be empty.");
        }
        String trimmed = rawContent.trim();
        if (trimmed.length() > 5_000_000) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "OpenAPI document exceeds 5 MB limit.");
        }

        Map<String, Object> root;
        try {
            if (trimmed.startsWith("{")) {
                root = JSON_MAPPER.readValue(trimmed, LinkedHashMap.class);
            } else {
                LoaderOptions options = new LoaderOptions();
                options.setMaxAliasesForCollections(50);
                options.setAllowDuplicateKeys(false);
                Yaml yaml = new Yaml(new SafeConstructor(options));
                Object parsed = yaml.load(trimmed);
                if (!(parsed instanceof Map<?, ?> map)) {
                    throw new ApiException(HttpStatus.BAD_REQUEST, "OpenAPI document must be a JSON or YAML object.");
                }
                root = (Map<String, Object>) map;
            }
        } catch (ApiException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Failed to parse OpenAPI JSON/YAML safely.");
        }

        Object versionObj = root.get("openapi");
        String version = versionObj != null ? versionObj.toString() : "";
        if (!version.startsWith("3.")) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "Only OpenAPI 3.x documents are supported (found openapi='" + version + "').");
        }

        Object globalSecurityObj = root.get("security");
        List<String> globalSchemes = extractSecurityNames(globalSecurityObj);
        boolean hasGlobalSecurity = !globalSchemes.isEmpty();

        Object pathsObj = root.get("paths");
        if (!(pathsObj instanceof Map<?, ?> pathsMap) || pathsMap.isEmpty()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "OpenAPI document contains no paths.");
        }

        List<DiscoveredEndpoint> endpoints = new ArrayList<>();
        for (Map.Entry<?, ?> pathEntry : pathsMap.entrySet()) {
            String path = pathEntry.getKey() != null ? pathEntry.getKey().toString() : "";
            if (!path.startsWith("/") || !(pathEntry.getValue() instanceof Map<?, ?> methodsMap)) {
                continue;
            }

            for (Map.Entry<?, ?> methodEntry : methodsMap.entrySet()) {
                String methodLower = methodEntry.getKey() != null
                        ? methodEntry.getKey().toString().toLowerCase(Locale.ROOT)
                        : "";
                if (!HTTP_METHODS.contains(methodLower) || !(methodEntry.getValue() instanceof Map<?, ?> op)) {
                    continue;
                }

                List<String> flags = new ArrayList<>();
                EndpointAuthStatus authStatus;
                String secDetails;

                if (op.containsKey("security")) {
                    List<String> opSchemes = extractSecurityNames(op.get("security"));
                    if (opSchemes.isEmpty()) {
                        authStatus = EndpointAuthStatus.ANON_OR_PUBLIC;
                        secDetails = "Operation explicitly overrides security with empty requirement []";
                        flags.add("PUBLIC_OVERRIDE");
                    } else {
                        authStatus = EndpointAuthStatus.DECLARED;
                        secDetails = "Schemes: " + String.join(", ", opSchemes);
                    }
                } else if (hasGlobalSecurity) {
                    authStatus = EndpointAuthStatus.DECLARED;
                    secDetails = "Inherited global schemes: " + String.join(", ", globalSchemes);
                } else {
                    authStatus = EndpointAuthStatus.MISSING;
                    secDetails = "No operation or root security scheme declared in OpenAPI spec";
                    flags.add("NO_AUTH_DECLARED");
                }

                if (PATH_PARAM_PATTERN.matcher(path).find()) {
                    flags.add("BOLA_MANUAL_REVIEW");
                }

                String opId = op.get("operationId") != null ? op.get("operationId").toString() : null;
                endpoints.add(new DiscoveredEndpoint(
                        EndpointSourceKind.OPENAPI_3,
                        methodLower.toUpperCase(Locale.ROOT),
                        path,
                        null,
                        opId,
                        "DECLARED",
                        authStatus,
                        secDetails,
                        flags,
                        sourceLabel != null && !sourceLabel.isBlank() ? sourceLabel : "openapi-import",
                        null
                ));
            }
        }

        if (endpoints.isEmpty()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "No valid HTTP operations found in OpenAPI paths.");
        }
        return endpoints;
    }

    private List<String> extractSecurityNames(Object securityObj) {
        List<String> names = new ArrayList<>();
        if (!(securityObj instanceof List<?> list)) {
            return names;
        }
        for (Object item : list) {
            if (item instanceof Map<?, ?> map) {
                for (Object key : map.keySet()) {
                    if (key != null) names.add(key.toString());
                }
            }
        }
        return names;
    }
}
