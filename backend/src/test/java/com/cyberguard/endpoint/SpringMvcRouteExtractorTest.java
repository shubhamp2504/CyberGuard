package com.cyberguard.endpoint;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

class SpringMvcRouteExtractorTest {

    @TempDir
    Path tempDir;

    @Test
    void extractsLegacySpringMvcRoutesAndCrossReferencesShiroAndHdiv() throws Exception {
        Files.writeString(tempDir.resolve("shiro.xml"), """
                <value>
                  /no-auth/** = anon
                  /secure/** = authenticationFilter
                  /** = authenticationFilter
                </value>
                """);
        Files.writeString(tempDir.resolve("hdiv.xml"), """
                <hdiv:paramsWithoutValidation>
                  <hdiv:mapping url=".*/exemption/.*" parameters=".*"/>
                </hdiv:paramsWithoutValidation>
                """);
        Files.writeString(tempDir.resolve("EmployerController.java"), """
                @Controller
                @RequestMapping("/secure/exemption")
                public class EmployerController {

                    @RequestMapping(value = "/member/{uan}", method = RequestMethod.GET)
                    @ResponseBody
                    public String getMember(String uan) { return uan; }

                    @PostMapping("/submit")
                    public String submitForm() { return "view"; }
                }
                """);
        Files.writeString(tempDir.resolve("PublicController.java"), """
                @RestController
                @RequestMapping("/no-auth")
                public class PublicController {

                    @GetMapping("/otp")
                    public String otp() { return "ok"; }
                }
                """);

        SpringMvcRouteExtractor extractor = new SpringMvcRouteExtractor();
        SpringMvcRouteExtractor.ExtractionResult result = extractor.extractFromWorkspace(tempDir);

        assertThat(result.endpoints()).hasSize(3);

        DiscoveredEndpoint member = result.endpoints().stream()
                .filter(e -> e.path().equals("/secure/exemption/member/{uan}")).findFirst().orElseThrow();
        assertThat(member.httpMethod()).isEqualTo("GET");
        assertThat(member.responseMode()).isEqualTo("JSON_BODY");
        assertThat(member.authStatus()).isEqualTo(EndpointAuthStatus.DECLARED);
        assertThat(member.reviewFlags()).contains("HDIV_EXEMPTION", "BOLA_MANUAL_REVIEW");

        DiscoveredEndpoint submit = result.endpoints().stream()
                .filter(e -> e.path().equals("/secure/exemption/submit")).findFirst().orElseThrow();
        assertThat(submit.httpMethod()).isEqualTo("POST");
        assertThat(submit.responseMode()).isEqualTo("VIEW_OR_JSP");

        DiscoveredEndpoint otp = result.endpoints().stream()
                .filter(e -> e.path().equals("/no-auth/otp")).findFirst().orElseThrow();
        assertThat(otp.authStatus()).isEqualTo(EndpointAuthStatus.ANON_OR_PUBLIC);
        assertThat(otp.reviewFlags()).contains("ANON_RULE_MATCH");
    }
}
