package com.cyberguard.scanner;

import com.cyberguard.common.ApiException;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockMultipartFile;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SourceIntakeServiceTest {

    @Test
    void rejectsZipSlipTraversalEntry() throws Exception {
        SourceIntakeService service = new SourceIntakeService("");
        byte[] maliciousZip = buildZip("../../evil.txt", "pwned");
        MockMultipartFile file = new MockMultipartFile("file", "bad.zip", "application/zip", maliciousZip);

        assertThatThrownBy(() -> service.extractUploadedZip(file))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("zip-slip");
    }

    @Test
    void extractsSafeZipIntoIsolatedWorkspace() throws Exception {
        SourceIntakeService service = new SourceIntakeService("");
        byte[] goodZip = buildZip("employer/pom.xml", "<project></project>");
        MockMultipartFile file = new MockMultipartFile("file", "repo.zip", "application/zip", goodZip);

        Path workspace = service.extractUploadedZip(file);
        try {
            assertThat(Files.exists(workspace.resolve("employer/pom.xml"))).isTrue();
        } finally {
            service.deleteQuietly(workspace);
        }
        assertThat(Files.exists(workspace)).isFalse();
    }

    @Test
    void blocksLocalPathWhenAllowedRootsEmpty() {
        SourceIntakeService service = new SourceIntakeService("");
        assertThatThrownBy(() -> service.validateLocalSourcePath("C:\\Windows"))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("disabled");
    }

    private byte[] buildZip(String entryName, String content) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            zos.putNextEntry(new ZipEntry(entryName));
            zos.write(content.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        return baos.toByteArray();
    }
}
