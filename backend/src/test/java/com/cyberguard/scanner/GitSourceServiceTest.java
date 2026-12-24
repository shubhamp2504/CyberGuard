package com.cyberguard.scanner;

import com.cyberguard.common.ApiException;
import com.cyberguard.security.SsrfGuardService;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class GitSourceServiceTest {

    private final GitSourceService service = new GitSourceService(Mockito.mock(SsrfGuardService.class));

    @Test
    void rejectsUnsafeProtocolsCredentialsAndBranchNames() {
        assertThrows(ApiException.class, () -> service.validateRepoUrl("file:///etc/passwd"));
        assertThrows(ApiException.class, () -> service.validateRepoUrl("ssh://git@github.com/org/repo.git"));
        assertThrows(ApiException.class, () -> service.validateRepoUrl("https://user:token@github.com/org/repo.git"));
        assertThrows(ApiException.class, () -> service.validateRepoUrl("--upload-pack=sh"));

        assertThrows(ApiException.class, () -> service.validateBranch("-main"));
        assertThrows(ApiException.class, () -> service.validateBranch("feature/../main"));
        assertThrows(ApiException.class, () -> service.validateBranch("main@{0}"));
        assertEquals("release/v2.1-rc1", service.validateBranch("release/v2.1-rc1"));
    }
}
