package com.finshield.offline;

import com.finshield.security.AuthUser;
import jakarta.servlet.http.HttpServletRequest;
import java.math.BigDecimal;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/offline")
public class OfflineController {

    public record IssueRequest(BigDecimal amountLimit, String currency, Integer ttlMinutes, String cardId) {}
    public record RedeemRequest(String token, BigDecimal amount, String merchant) {}

    private final OfflineService offline;

    public OfflineController(OfflineService offline) {
        this.offline = offline;
    }

    @PostMapping("/tokens")
    public ResponseEntity<Map<String, Object>> issue(@AuthenticationPrincipal AuthUser user, @RequestBody IssueRequest body,
                                                     HttpServletRequest req) {
        return ResponseEntity.status(HttpStatus.CREATED).body(offline.issue(user.id(), user.email(), body.amountLimit(),
                body.currency(), body.ttlMinutes(), body.cardId(), req.getRemoteAddr()));
    }

    @GetMapping("/tokens")
    public List<Map<String, Object>> mine(@AuthenticationPrincipal AuthUser user) {
        return offline.mine(user.id());
    }

    @DeleteMapping("/tokens/{jti}")
    public Map<String, Object> revoke(@AuthenticationPrincipal AuthUser user, @PathVariable String jti,
                                      HttpServletRequest req) {
        return offline.revoke(user.id(), jti, req.getRemoteAddr());
    }

    @PostMapping("/redeem")
    public Map<String, Object> redeem(@AuthenticationPrincipal AuthUser user, @RequestBody RedeemRequest body,
                                      HttpServletRequest req) {
        return offline.redeem(user.id(), body.token(), body.amount(), body.merchant(), req.getRemoteAddr());
    }
}
