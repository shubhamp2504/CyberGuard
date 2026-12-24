package com.cyberguard.scanner;

import com.cyberguard.scan.ExecutionStatus;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

class BuiltinSourceHygieneScannerTest {

    @TempDir
    Path tempDir;

    @Test
    void detectsLegacySecretsKeystoresConfigAndCodeHygieneIssuesWithRedaction() throws Exception {
        String fakeToken = "sqp_" + "0123456789abcdef0123456789abcdef";
        Files.writeString(tempDir.resolve("sonar-project.properties"),
                "# sonar.token=" + fakeToken + "\n");
        Files.writeString(tempDir.resolve("jdbcDev.properties"),
                "db.password=MyPlaintextDbPass123\n");
        Files.write(tempDir.resolve("cert.pfx"), new byte[]{1, 2, 3});
        Files.writeString(tempDir.resolve("web.xml"),
                "<context-param><param-value>dev</param-value></context-param>\n<!-- <secure>true</secure> -->\n");
        Files.writeString(tempDir.resolve("hdiv.xml"),
                "<hdiv:config confidentiality=\"false\" avoidCookiesIntegrity=\"true\">\n<hdiv:mapping url=\"/.*\" parameters=\".*\"/>\n");
        Files.writeString(tempDir.resolve("pom.xml"),
                "<dependencies>\n<dependency><artifactId>commons-lang</artifactId></dependency>\n<dependency><artifactId>commons-lang3</artifactId></dependency>\n<dependency><artifactId>itextpdf</artifactId><version>5.5.13.3</version></dependency>\n</dependencies>");
        Files.writeString(tempDir.resolve("DemoDao.java"),
                "String q = \"SELECT * FROM users WHERE id = \" + userId;\n");
        Files.writeString(tempDir.resolve("view.js"),
                "el.innerHTML = userInput;\n");

        BuiltinSourceHygieneScanner scanner = new BuiltinSourceHygieneScanner();
        ScannerExecutionResult result = scanner.scan(tempDir, () -> false);

        assertThat(result.status()).isEqualTo(ExecutionStatus.COMPLETED);
        assertThat(result.findings()).extracting(NormalizedFinding::ruleId).contains(
                "CG-SECRET-TOKEN",
                "CG-SECRET-PROPERTY",
                "CG-KEYSTORE-EMBEDDED",
                "CG-WEBXML-DEV-PROFILE",
                "CG-WEBXML-COOKIE-SECURE-DISABLED",
                "CG-HDIV-WEAK-CONFIG",
                "CG-HDIV-VALIDATION-BYPASS",
                "CG-POM-LEGACY-DUPLICATE",
                "CG-POM-AGPL-LICENSE",
                "CG-JAVA-SQL-CONCAT",
                "CG-JS-DOM-SINK"
        );
        // Ensure NO raw secret ever escapes into persisted evidence
        for (NormalizedFinding f : result.findings()) {
            assertThat(f.redactedEvidence()).doesNotContain(fakeToken);
            assertThat(f.redactedEvidence()).doesNotContain("MyPlaintextDbPass123");
        }
    }

    @Test
    void skipsI18nLabelsAndRespectsCyberguardIgnoreWhileStillCatchingTokens() throws Exception {
        String fakeToken = "sqp_" + "abcdef0123456789abcdef0123456789";
        Files.writeString(tempDir.resolve("messages_english.properties"),
                "label.password=Enter your password\naccidental.token=" + fakeToken + "\n");
        Files.createDirectories(tempDir.resolve("legacy"));
        Files.writeString(tempDir.resolve("legacy/OldDao.java"),
                "String q = \"SELECT * FROM t WHERE a = \" + x;\n");
        Files.writeString(tempDir.resolve(".cyberguardignore"),
                "# Ignore archived legacy folder\nlegacy/\n");

        BuiltinSourceHygieneScanner scanner = new BuiltinSourceHygieneScanner(100);
        ScannerExecutionResult result = scanner.scan(tempDir, () -> false);

        assertThat(result.status()).isEqualTo(ExecutionStatus.COMPLETED);
        // i18n label must NOT trigger CG-SECRET-PROPERTY, but real token inside it MUST trigger CG-SECRET-TOKEN
        assertThat(result.findings()).extracting(NormalizedFinding::ruleId)
                .contains("CG-SECRET-TOKEN")
                .doesNotContain("CG-SECRET-PROPERTY", "CG-JAVA-SQL-CONCAT");
    }
}
