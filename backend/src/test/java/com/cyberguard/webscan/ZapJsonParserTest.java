package com.cyberguard.webscan;

import com.cyberguard.finding.FindingConfidence;
import com.cyberguard.finding.FindingSeverity;
import com.cyberguard.scanner.NormalizedFinding;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ZapJsonParserTest {

    @Test
    void parsesOwaspZapPassiveAlertsAndStripsHtml() {
        String json = """
                {
                  "site": [
                    {
                      "@name": "https://staging.example.org",
                      "alerts": [
                        {
                          "pluginid": "10038",
                          "alert": "Content Security Policy (CSP) Header Not Set",
                          "name": "Content Security Policy (CSP) Header Not Set",
                          "riskcode": "2",
                          "confidence": "3",
                          "desc": "<p>CSP is an added layer of security.</p>",
                          "solution": "<p>Set a strict CSP header.</p>"
                        }
                      ]
                    }
                  ]
                }
                """;

        List<NormalizedFinding> findings = OwaspZapPassiveAdapter.parseZapJson(json);

        assertThat(findings).hasSize(1);
        NormalizedFinding f = findings.get(0);
        assertThat(f.toolName()).isEqualTo("OWASP_ZAP_PASSIVE");
        assertThat(f.ruleId()).isEqualTo("ZAP-10038");
        assertThat(f.severity()).isEqualTo(FindingSeverity.MEDIUM);
        assertThat(f.confidence()).isEqualTo(FindingConfidence.HIGH);
        assertThat(f.description()).isEqualTo("CSP is an added layer of security.");
    }
}
