package com.cyberguard.autopatch;

import com.cyberguard.asset.Asset;
import com.cyberguard.common.ApiException;
import com.cyberguard.finding.Finding;
import com.cyberguard.finding.FindingConfidence;
import com.cyberguard.finding.FindingSeverity;
import com.cyberguard.project.Project;
import com.cyberguard.scan.ScanJob;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AutoPatchServiceTest {

    private final AutoPatchService service = new AutoPatchService();

    @Test
    void appliesTierACookieFixIdempotentSqlCommentAndRedactedSecretOptIn(@TempDir Path workspace) throws Exception {
        // 1. web.xml with commented secure cookie
        Path webXml = workspace.resolve("src/main/webapp/WEB-INF/web.xml");
        Files.createDirectories(webXml.getParent());
        Files.writeString(webXml, "<cookie-config>\n    <!-- <secure>true</secure> -->\n</cookie-config>\n", StandardCharsets.UTF_8);

        // 2. Java file with CRLF endings
        Path daoJava = workspace.resolve("src/main/java/DemoDao.java");
        Files.createDirectories(daoJava.getParent());
        Files.writeString(daoJava, "class DemoDao {\r\n    String sql = \"SELECT * FROM t WHERE id=\" + id;\r\n}\r\n", StandardCharsets.UTF_8);

        // 3. Properties file with fake test secret (must NEVER appear in diff!)
        String fakeSecret = "SuperSecretDemoVal_987654";
        Path props = workspace.resolve("config/app.properties");
        Files.createDirectories(props.getParent());
        Files.writeString(props, "db.password=" + fakeSecret + "\n", StandardCharsets.UTF_8);

        Finding fCookie = finding("CYBERGUARD_BUILTIN", "CG-WEBXML-COOKIE-SECURE-DISABLED",
                "Cookie secure disabled", FindingSeverity.HIGH, "src/main/webapp/WEB-INF/web.xml", 2, null);
        Finding fSql = finding("CYBERGUARD_BUILTIN", "CG-JAVA-SQL-CONCAT",
                "SQL concat", FindingSeverity.MEDIUM, "src/main/java/DemoDao.java", 2, null);
        Finding fSecret = finding("CYBERGUARD_BUILTIN", "CG-SECRET-PROPERTY",
                "Hardcoded credential property: db.password", FindingSeverity.HIGH, "config/app.properties", 1, "db.password=[REDACTED]");
        Finding fTrivy = finding("TRIVY", "CVE-2024-38816",
                "Spring vuln", FindingSeverity.HIGH, "pom.xml", null, null);

        // Without secret opt-in: cookie + SQL apply, secret + trivy blocked
        AutoPatchRequest noOptIn = new AutoPatchRequest(
                List.of(fCookie.getId(), fSql.getId(), fSecret.getId(), fTrivy.getId()),
                false, Map.of(), false
        );
        PatchPreviewResponse p1 = service.preview(workspace, List.of(fCookie, fSql, fSecret, fTrivy), noOptIn);
        assertEquals(2, p1.applicableCount());
        assertEquals(2, p1.blockedCount());
        assertFalse(p1.containsRedactedSecrets());

        // With secret opt-in: 3 apply, 1 blocked, raw secret NEVER leaks in diff!
        AutoPatchRequest withOptIn = new AutoPatchRequest(
                List.of(fCookie.getId(), fSql.getId(), fSecret.getId(), fTrivy.getId()),
                true, Map.of(fSecret.getId(), "DB_PASSWORD"), true
        );
        AutoPatchService.PackagedPatchZip packaged = service.applyAndPackageZip(
                workspace, List.of(fCookie, fSql, fSecret, fTrivy), withOptIn, "demo.zip");
        try {
            assertEquals(3, packaged.preview().applicableCount());
            assertEquals(1, packaged.preview().blockedCount());
            assertTrue(packaged.preview().containsRedactedSecrets());
            assertFalse(packaged.preview().combinedUnifiedDiff().contains(fakeSecret),
                    "Raw secret MUST never appear in unified diff");
            assertTrue(packaged.preview().combinedUnifiedDiff().contains("[REDACTED_SECRET]"));

            // Verify patched files on disk
            String patchedWebXml = Files.readString(webXml, StandardCharsets.UTF_8);
            assertTrue(patchedWebXml.contains("<!-- CyberGuard [CG-WEBXML-COOKIE-SECURE-DISABLED"));
            assertTrue(patchedWebXml.contains("\n    <secure>true</secure>\n"));

            String patchedJava = Files.readString(daoJava, StandardCharsets.UTF_8);
            assertTrue(patchedJava.contains("\r\n"), "Must preserve CRLF line endings");
            assertTrue(patchedJava.contains("// CyberGuard [CG-JAVA-SQL-CONCAT"));
            assertTrue(patchedJava.contains("String sql = \"SELECT * FROM t WHERE id=\" + id;"), "Must preserve runtime SQL");

            String patchedProps = Files.readString(props, StandardCharsets.UTF_8);
            assertTrue(patchedProps.contains("db.password=${DB_PASSWORD}"));
            assertFalse(patchedProps.contains(fakeSecret));

            // Verify ZIP contains patch & summary files
            Set<String> zipNames = new java.util.HashSet<>();
            try (ZipInputStream zis = new ZipInputStream(Files.newInputStream(packaged.zipFilePath()))) {
                ZipEntry e;
                while ((e = zis.getNextEntry()) != null) {
                    zipNames.add(e.getName());
                }
            }
            assertTrue(zipNames.contains("CYBERGUARD_REMEDIATION.patch"));
            assertTrue(zipNames.contains("CYBERGUARD_REMEDIATION_SUMMARY.md"));

            // Idempotency: re-running SQL comment skips (line shifted by comment, verify skip on exact comment line)
            Finding fSqlAgain = finding("CYBERGUARD_BUILTIN", "CG-JAVA-SQL-CONCAT",
                    "SQL concat", FindingSeverity.MEDIUM, "src/main/java/DemoDao.java", 3, null);
            PatchPreviewResponse rerun = service.preview(workspace, List.of(fSqlAgain),
                    new AutoPatchRequest(List.of(fSqlAgain.getId()), false, Map.of(), false));
            assertEquals(0, rerun.applicableCount());
            assertEquals(1, rerun.skippedCount());
        } finally {
            Files.deleteIfExists(packaged.zipFilePath());
        }
    }

    @Test
    void rejectsOversizedBatch(@TempDir Path workspace) {
        List<Finding> tooMany = java.util.stream.IntStream.range(0, 26)
                .mapToObj(i -> finding("CYBERGUARD_BUILTIN", "CG-JAVA-SQL-CONCAT",
                        "t" + i, FindingSeverity.MEDIUM, "A.java", 1, null))
                .toList();
        AutoPatchRequest req = new AutoPatchRequest(tooMany.stream().map(Finding::getId).toList(), false, Map.of(), false);
        assertThrows(ApiException.class, () -> service.preview(workspace, tooMany, req));
    }

    private Finding finding(String tool, String ruleId, String title, FindingSeverity sev,
                            String filePath, Integer line, String evidence) {
        return new Finding(
                UUID.randomUUID(),
                Mockito.mock(Project.class),
                Mockito.mock(Asset.class),
                Mockito.mock(ScanJob.class),
                tool, ruleId, "fp-" + UUID.randomUUID(),
                title, "desc", "SAST", sev, FindingConfidence.HIGH,
                filePath, line, evidence, "impact", "fix", null, Instant.now()
        );
    }
}
