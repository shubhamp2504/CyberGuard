package com.cyberguard.config;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class OpenApiConfig {

    @Bean
    public OpenAPI cyberGuardOpenApi() {
        return new OpenAPI()
                .info(new Info()
                        .title("CyberGuard API")
                        .version("v1")
                        .description("Defensive security assessment platform — Phase 1 Foundation API"));
    }
}
