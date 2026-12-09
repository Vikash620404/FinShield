package com.finshield.auth;

import com.finshield.security.AuthUser;
import com.finshield.security.LoginRateLimiter;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    public record RegisterRequest(String email, String password) {}
    public record LoginRequest(String email, String password, String deviceName) {}
    public record RefreshRequest(String refreshToken) {}

    private final AuthService auth;
    private final LoginRateLimiter rateLimiter;

    public AuthController(AuthService auth, LoginRateLimiter rateLimiter) {
        this.auth = auth;
        this.rateLimiter = rateLimiter;
    }

    @PostMapping("/register")
    public ResponseEntity<Map<String, Object>> register(@RequestBody RegisterRequest body, HttpServletRequest req) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(auth.register(body.email(), body.password(), req.getRemoteAddr()));
    }

    @PostMapping("/login")
    public AuthService.TokenPair login(@RequestBody LoginRequest body, HttpServletRequest req) {
        rateLimiter.check(req.getRemoteAddr());
        return auth.login(body.email(), body.password(), body.deviceName(), req.getRemoteAddr());
    }

    @PostMapping("/refresh")
    public AuthService.TokenPair refresh(@RequestBody RefreshRequest body, HttpServletRequest req) {
        return auth.refresh(body.refreshToken(), req.getRemoteAddr());
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@AuthenticationPrincipal AuthUser user,
                                       @RequestBody(required = false) RefreshRequest body,
                                       HttpServletRequest req) {
        auth.logout(user, body == null ? null : body.refreshToken(), req.getRemoteAddr());
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/logout-all")
    public ResponseEntity<Void> logoutAll(@AuthenticationPrincipal AuthUser user, HttpServletRequest req) {
        auth.logoutAll(user, req.getRemoteAddr());
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/me")
    public Map<String, Object> me(@AuthenticationPrincipal AuthUser user) {
        return auth.me(user);
    }

    @GetMapping("/sessions")
    public List<Map<String, Object>> sessions(@AuthenticationPrincipal AuthUser user) {
        return auth.sessions(user);
    }
}
