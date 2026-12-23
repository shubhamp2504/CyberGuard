package com.cyberguard.endpoint;

import com.cyberguard.common.ApiException;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OpenApiImportParserTest {

    private final OpenApiImportParser parser = new OpenApiImportParser();

    @Test
    void parsesOpenApiYamlWithGlobalSecurityPublicOverrideAndBolaFlag() {
        String yaml = """
                openapi: 3.0.3
                info:
                  title: Portal API
                  version: 1.0.0
                security:
                  - bearerAuth: []
                paths:
                  /api/v1/health:
                    get:
                      operationId: getHealth
                      security: []
                  /api/v1/members/{uan}:
                    get:
                      operationId: getMember
                """;

        List<DiscoveredEndpoint> endpoints = parser.parse(yaml, "portal.yaml");

        assertThat(endpoints).hasSize(2);
        DiscoveredEndpoint health = endpoints.stream()
                .filter(e -> e.path().equals("/api/v1/health")).findFirst().orElseThrow();
        assertThat(health.authStatus()).isEqualTo(EndpointAuthStatus.ANON_OR_PUBLIC);
        assertThat(health.reviewFlags()).contains("PUBLIC_OVERRIDE");

        DiscoveredEndpoint member = endpoints.stream()
                .filter(e -> e.path().equals("/api/v1/members/{uan}")).findFirst().orElseThrow();
        assertThat(member.authStatus()).isEqualTo(EndpointAuthStatus.DECLARED);
        assertThat(member.reviewFlags()).contains("BOLA_MANUAL_REVIEW");
    }

    @Test
    void flagsMissingAuthWhenNoGlobalOrOperationSecurityExists() {
        String json = """
                {
                  "openapi": "3.1.0",
                  "paths": {
                    "/items": {
                      "post": { "operationId": "createItem" }
                    }
                  }
                }
                """;

        List<DiscoveredEndpoint> endpoints = parser.parse(json, "items.json");
        assertThat(endpoints).hasSize(1);
        assertThat(endpoints.get(0).authStatus()).isEqualTo(EndpointAuthStatus.MISSING);
        assertThat(endpoints.get(0).reviewFlags()).contains("NO_AUTH_DECLARED");
    }

    @Test
    void rejectsUnsafeYamlTagsAndNonOpenApi3Specs() {
        String evilYaml = "!!javax.script.ScriptEngineManager [foo]";
        assertThatThrownBy(() -> parser.parse(evilYaml, "evil.yaml"))
                .isInstanceOf(ApiException.class);

        String swagger2 = "{\"swagger\":\"2.0\",\"paths\":{\"/a\":{\"get\":{}}}}";
        assertThatThrownBy(() -> parser.parse(swagger2, "swagger2.json"))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("OpenAPI 3.x");
    }
}
