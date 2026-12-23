package com.cyberguard.auth;

import com.cyberguard.audit.AuditService;
import com.cyberguard.user.UserAccount;
import com.cyberguard.user.UserResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.Locale;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthService authService;
    private final AuthenticationManager authenticationManager;
    private final AuthRateLimiter rateLimiter;
    private final AuditService auditService;

    public AuthController(AuthService authService,
                          AuthenticationManager authenticationManager,
                          AuthRateLimiter rateLimiter,
                          AuditService auditService) {
        this.authService = authService;
        this.authenticationManager = authenticationManager;
        this.rateLimiter = rateLimiter;
        this.auditService = auditService;
    }

    @GetMapping("/csrf")
    public CsrfResponse csrf(CsrfToken csrfToken) {
        return new CsrfResponse(csrfToken.getHeaderName(), csrfToken.getToken());
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    public UserResponse register(@Valid @RequestBody RegisterRequest request, HttpServletRequest httpRequest) {
        rateLimiter.checkAndRecord("register:" + clientIp(httpRequest));
        return authService.register(request, clientIp(httpRequest));
    }

    @PostMapping("/login")
    public UserResponse login(@Valid @RequestBody LoginRequest request,
                              HttpServletRequest httpRequest,
                              HttpServletResponse httpResponse) {
        String ip = clientIp(httpRequest);
        String email = request.email().trim().toLowerCase(Locale.ROOT);
        rateLimiter.checkAndRecord("login:" + ip);

        try {
            Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(email, request.password())
            );

            HttpSession existingSession = httpRequest.getSession(false);
            if (existingSession != null) {
                existingSession.invalidate();
            }
            HttpSession newSession = httpRequest.getSession(true);

            SecurityContext context = SecurityContextHolder.createEmptyContext();
            context.setAuthentication(authentication);
            SecurityContextHolder.setContext(context);
            newSession.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, context);

            UserAccount user = authService.getCurrentUser(authentication);
            auditService.record(user, "USER_LOGIN_SUCCESS", "USER", user.getId().toString(),
                    "SUCCESS", "Authenticated via session cookie", ip);

            return UserResponse.from(user);
        } catch (BadCredentialsException | DisabledException ex) {
            auditService.recordAnonymous(email, "USER_LOGIN_FAILED", "USER", null,
                    "DENIED", "Invalid credentials or disabled account", ip);
            throw ex;
        }
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(Authentication authentication, HttpServletRequest httpRequest) {
        String ip = clientIp(httpRequest);
        if (authentication != null && authentication.isAuthenticated()) {
            try {
                UserAccount user = authService.getCurrentUser(authentication);
                auditService.record(user, "USER_LOGOUT", "USER", user.getId().toString(),
                        "SUCCESS", "User signed out", ip);
            } catch (RuntimeException ignored) {
                // Ensure session invalidation still proceeds cleanly.
            }
        }
        HttpSession session = httpRequest.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        SecurityContextHolder.clearContext();
    }

    @GetMapping("/me")
    public UserResponse me(Authentication authentication) {
        return UserResponse.from(authService.getCurrentUser(authentication));
    }

    private String clientIp(HttpServletRequest request) {
        return request.getRemoteAddr() != null ? request.getRemoteAddr() : "unknown";
    }
}
