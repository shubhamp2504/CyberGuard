package com.cyberguard.threat;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class StackMatcherAndKevParserTest {

    @Test
    void matchesJavaEnterpriseStackWithoutMatchingJavaScript() {
        List<String> springTags = StackMatcher.match("VMware", "Spring Framework", "Spring4Shell", "RCE in Spring MVC");
        assertTrue(springTags.contains("Spring"));

        List<String> apacheTags = StackMatcher.match("Apache", "Log4j", "Log4Shell", "Remote code execution");
        assertTrue(apacheTags.contains("Apache"));
        assertTrue(apacheTags.contains("Log4j"));

        List<String> jsOnly = StackMatcher.match("Example", "Widget", "JavaScript XSS", "Flaw in JavaScript parser");
        assertFalse(jsOnly.contains("Java"));

        List<String> proseOnly = StackMatcher.match("ADOdb", "ADOdb", "ADOdb SQL Injection",
                "Occurs when connecting to PostgreSQL and executing Java queries.");
        assertTrue(proseOnly.isEmpty());
    }

    @Test
    void parsesAndScoresCisaKevJsonOffline() throws Exception {
        String sample = """
                {
                  "catalogVersion": "2026.12.23",
                  "dateReleased": "2026-12-23T00:00:00.000Z",
                  "vulnerabilities": [
                    {
                      "cveID": "CVE-2022-22965",
                      "vendorProject": "VMware",
                      "product": "Spring Framework",
                      "vulnerabilityName": "Spring Framework RCE",
                      "dateAdded": "2022-04-04",
                      "shortDescription": "Spring MVC parameter binding vulnerability.",
                      "requiredAction": "Apply vendor updates.",
                      "dueDate": "2022-04-25",
                      "knownRansomwareCampaignUse": "Unknown",
                      "cwes": ["CWE-94"]
                    },
                    {
                      "cveID": "CVE-2024-0001",
                      "vendorProject": "Contoso",
                      "product": "RouterOS",
                      "vulnerabilityName": "Auth bypass",
                      "dateAdded": "2024-01-10",
                      "shortDescription": "Network appliance flaw.",
                      "requiredAction": "Upgrade firmware.",
                      "dueDate": "2024-01-31",
                      "knownRansomwareCampaignUse": "Known",
                      "cwes": ["CWE-287"]
                    }
                  ]
                }
                """;
        ThreatIntelService service = new ThreatIntelService(null, null, null, new ObjectMapper());
        ThreatIntelService.ParsedFeed parsed = service.parseAndScoreFeed(sample, Instant.now());

        assertEquals("2026.12.23", parsed.catalogVersion());
        assertEquals(2, parsed.advisories().size());
        assertEquals(1, parsed.stackMatchedCount());
        assertEquals(1, parsed.ransomwareCount());
        assertTrue(parsed.advisories().get(0).isStackMatched());
        assertTrue(parsed.advisories().get(1).isKnownRansomwareUse());
    }
}
