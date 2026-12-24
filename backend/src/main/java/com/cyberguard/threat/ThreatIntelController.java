package com.cyberguard.threat;

import com.cyberguard.auth.AuthService;
import com.cyberguard.common.PageResponse;
import com.cyberguard.user.UserAccount;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/threat-intel")
public class ThreatIntelController {

    private final ThreatIntelService threatIntelService;
    private final AuthService authService;

    public ThreatIntelController(ThreatIntelService threatIntelService, AuthService authService) {
        this.threatIntelService = threatIntelService;
        this.authService = authService;
    }

    @GetMapping("/summary")
    public ThreatIntelService.ThreatIntelSummaryDto summary() {
        return threatIntelService.summary();
    }

    @GetMapping("/advisories")
    public PageResponse<ThreatIntelService.ThreatAdvisoryDto> list(
            @RequestParam(required = false) String search,
            @RequestParam(required = false) Boolean stackOnly,
            @RequestParam(required = false) Boolean ransomwareOnly,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size
    ) {
        return threatIntelService.list(search, stackOnly, ransomwareOnly, page, size);
    }

    @PostMapping("/sync")
    @PreAuthorize("hasRole('ADMIN')")
    public ThreatIntelService.ThreatSyncResultDto sync(
            @RequestParam(defaultValue = "false") boolean forceReindex,
            Authentication authentication,
            HttpServletRequest request
    ) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return threatIntelService.syncFromCisa(actor, request.getRemoteAddr(), forceReindex);
    }
}
