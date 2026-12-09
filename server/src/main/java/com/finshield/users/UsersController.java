package com.finshield.users;

import com.finshield.error.ApiException;
import com.finshield.security.AuthUser;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/users")
public class UsersController {

    public record PublicKeyRequest(Object jwk) {}

    private final PublicKeyService keys;

    public UsersController(PublicKeyService keys) {
        this.keys = keys;
    }

    @PutMapping("/me/public-key")
    public Map<String, Object> register(@AuthenticationPrincipal AuthUser user, @RequestBody PublicKeyRequest body,
                                        HttpServletRequest req) {
        return keys.register(user.id(), body.jwk(), req.getRemoteAddr());
    }

    /** Another user's device key. Same 404 for "no such user" and "no key yet". */
    @GetMapping("/public-key")
    public Map<String, Object> lookup(@AuthenticationPrincipal AuthUser user, @RequestParam String email) {
        PublicKeyService.UserKey key = keys.byEmail(email)
                .filter(k -> k.jwk() != null)
                .orElseThrow(() -> new ApiException(404, "No FinShield user with P2P set up has that email"));
        return key.toJson();
    }
}
