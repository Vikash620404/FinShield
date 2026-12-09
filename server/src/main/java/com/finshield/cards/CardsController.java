package com.finshield.cards;

import com.fasterxml.jackson.databind.JsonNode;
import com.finshield.security.AuthUser;
import com.finshield.security.SecureChannel;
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
@RequestMapping("/api/cards")
public class CardsController {

    public record ChargeRequest(BigDecimal amount, String currency) {}

    private final CardService cards;
    private final SecureChannel channel;

    public CardsController(CardService cards, SecureChannel channel) {
        this.cards = cards;
        this.channel = channel;
    }

    @GetMapping
    public List<Map<String, Object>> list(@AuthenticationPrincipal AuthUser user) {
        return cards.list(user.id());
    }

    /** Body must be a secure envelope; a plain JSON card number is refused. The response is encrypted too. */
    @PostMapping
    public ResponseEntity<Map<String, Object>> add(@AuthenticationPrincipal AuthUser user,
                                                   @RequestBody JsonNode envelope, HttpServletRequest req) {
        SecureChannel.Opened opened = channel.open(envelope, "POST", "/api/cards");
        Map<String, Object> card;
        try {
            card = cards.add(user.id(), opened.body(), req.getRemoteAddr());
        } catch (RuntimeException e) {
            channel.discard(opened);
            throw e;
        }
        return ResponseEntity.status(HttpStatus.CREATED).body(channel.seal(opened, card));
    }

    @PostMapping("/{id}/charge")
    public Map<String, Object> charge(@AuthenticationPrincipal AuthUser user, @PathVariable String id,
                                      @RequestBody ChargeRequest body, HttpServletRequest req) {
        return cards.charge(user.id(), id, body.amount(), body.currency(), req.getRemoteAddr());
    }

    @GetMapping("/{id}/charges")
    public List<Map<String, Object>> charges(@AuthenticationPrincipal AuthUser user, @PathVariable String id) {
        return cards.charges(user.id(), id);
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@AuthenticationPrincipal AuthUser user, @PathVariable String id,
                                       HttpServletRequest req) {
        cards.delete(user.id(), id, req.getRemoteAddr());
        return ResponseEntity.noContent().build();
    }
}
