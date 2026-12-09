package com.finshield.payments;

import com.fasterxml.jackson.databind.JsonNode;
import com.finshield.security.AuthUser;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/payments")
public class PaymentsController {

    public record SendRequest(String toEmail, JsonNode envelope, String signature) {}
    public record AnswerRequest(String status) {}

    private final PaymentService payments;

    public PaymentsController(PaymentService payments) {
        this.payments = payments;
    }

    @PostMapping("/requests")
    public ResponseEntity<Map<String, Object>> send(@AuthenticationPrincipal AuthUser user, @RequestBody SendRequest body,
                                                    HttpServletRequest req) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(payments.send(user.id(), body.toEmail(), body.envelope(), body.signature(), req.getRemoteAddr()));
    }

    @GetMapping("/inbox")
    public List<Map<String, Object>> inbox(@AuthenticationPrincipal AuthUser user) {
        return payments.inbox(user.id());
    }

    @GetMapping("/sent")
    public List<Map<String, Object>> sent(@AuthenticationPrincipal AuthUser user) {
        return payments.sent(user.id());
    }

    @PatchMapping("/requests/{id}")
    public Map<String, Object> answer(@AuthenticationPrincipal AuthUser user, @PathVariable String id,
                                      @RequestBody AnswerRequest body, HttpServletRequest req) {
        return payments.answer(user.id(), id, body.status(), req.getRemoteAddr());
    }
}
