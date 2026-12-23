package com.cyberguard.scanner;

import com.cyberguard.finding.FindingSeverity;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ScannerJsonParsersTest {

    @Test
    void parsesGitleaksJsonAndAlwaysMasksSecretValue() {
        String fakeSecret = "ghp_" + "1234567890abcdefghijklmnopqrstuv";
        String json = """
                [
                  {
                    "RuleID": "github-pat",
                    "Description": "GitHub Personal Access Token",
                    "File": "config/app.properties",
                    "StartLine": 12,
                    "Secret": "%s"
                  }
                ]
                """.formatted(fakeSecret);

        List<NormalizedFinding> findings = ScannerJsonParsers.parseGitleaksJson(json);

        assertThat(findings).hasSize(1);
        NormalizedFinding f = findings.get(0);
        assertThat(f.toolName()).isEqualTo("GITLEAKS");
        assertThat(f.filePath()).isEqualTo("config/app.properties");
        assertThat(f.lineNumber()).isEqualTo(12);
        assertThat(f.redactedEvidence()).doesNotContain(fakeSecret).contains("[REDACTED]");
    }

    @Test
    void parsesTrivyVulnerabilitiesAndMisconfigurations() {
        String json = """
                {
                  "Results": [
                    {
                      "Target": "employer/pom.xml",
                      "Vulnerabilities": [
                        {
                          "VulnerabilityID": "CVE-2015-7501",
                          "PkgName": "commons-collections:commons-collections",
                          "InstalledVersion": "3.2.1",
                          "FixedVersion": "3.2.2",
                          "Severity": "CRITICAL",
                          "Title": "Apache Commons Collections deserialization",
                          "Description": "Unsafe deserialization vulnerability.",
                          "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2015-7501"
                        }
                      ],
                      "Misconfigurations": [
                        {
                          "ID": "DS002",
                          "Title": "Container running as root",
                          "Description": "Image runs as root.",
                          "Severity": "HIGH",
                          "Message": "Specify USER directive",
                          "Resolution": "Add non-root USER"
                        }
                      ]
                    }
                  ]
                }
                """;

        List<NormalizedFinding> findings = ScannerJsonParsers.parseTrivyJson(json);

        assertThat(findings).hasSize(2);
        assertThat(findings.get(0).severity()).isEqualTo(FindingSeverity.CRITICAL);
        assertThat(findings.get(0).ruleId()).isEqualTo("CVE-2015-7501");
        assertThat(findings.get(1).category()).isEqualTo("CONFIG_MISCONFIG");
    }

    @Test
    void parsesSemgrepJsonAndRedactsSnippet() {
        String json = """
                {
                  "results": [
                    {
                      "check_id": "java.lang.security.audit.formatted-sql-string",
                      "path": "src/main/java/Repo.java",
                      "start": { "line": 42 },
                      "extra": {
                        "severity": "ERROR",
                        "message": "Detected formatted SQL string.",
                        "lines": "String password = \\"SecretVal99!\\"; execute(sql + id);",
                        "metadata": { "references": ["https://owasp.org/Top10/A03_2021-Injection/"] }
                      }
                    }
                  ]
                }
                """;

        List<NormalizedFinding> findings = ScannerJsonParsers.parseSemgrepJson(json);

        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).severity()).isEqualTo(FindingSeverity.HIGH);
        assertThat(findings.get(0).redactedEvidence()).doesNotContain("SecretVal99!").contains("[REDACTED]");
    }
}
