package com.finshield.cards;

import com.fasterxml.jackson.databind.JsonNode;
import com.finshield.audit.AuditService;
import com.finshield.crypto.Aes;
import com.finshield.crypto.Random;
import com.finshield.crypto.VaultKeys;
import com.finshield.error.ApiException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Year;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Card Vault (PCI DSS 3.x). The full card number (PAN) exists in clear only in server memory,
 * briefly, as a byte array that is wiped after use. At rest it is AES-256-GCM encrypted with the
 * active data-encryption key; the AAD binds the ciphertext to its card id and user id, so a row
 * copied to another card or user fails to decrypt. The CVV is checked and dropped; it is never stored.
 */
@Service
public class CardService {

    private static final Logger log = LoggerFactory.getLogger(CardService.class);
    private static final Pattern CARD_ID = Pattern.compile("tok_[A-Za-z0-9_-]{22}");
    private static final Pattern HOLDER = Pattern.compile("[\\p{L} .'-]{2,26}");
    private static final Set<String> CURRENCIES = Set.of("INR", "USD", "EUR", "GBP");
    private static final BigDecimal MAX_AMOUNT = new BigDecimal("100000");
    /** Test card that the simulated processor always declines. */
    private static final String DECLINE_TEST_PAN = "4000000000000002";

    private final JdbcTemplate jdbc;
    private final VaultKeys keys;
    private final AuditService audit;

    public CardService(JdbcTemplate jdbc, VaultKeys keys, AuditService audit) {
        this.jdbc = jdbc;
        this.keys = keys;
        this.audit = audit;
    }

    // ------------------------------------------------------------------ queries

    public List<Map<String, Object>> list(String userId) {
        return jdbc.query("SELECT * FROM cards WHERE user_id = ? ORDER BY created_at DESC",
                CardService::masked, userId);
    }

    public List<Map<String, Object>> charges(String userId, String cardId) {
        requireCard(userId, cardId);
        return jdbc.query("""
                SELECT id, amount_cents, currency, status, auth_code, reason, created_at
                FROM charges WHERE card_id = ? AND user_id = ? ORDER BY created_at DESC LIMIT 50
                """,
                (rs, i) -> chargeJson(rs.getString("id"), rs.getLong("amount_cents"), rs.getString("currency"),
                        rs.getString("status"), rs.getString("auth_code"), rs.getString("reason"),
                        rs.getLong("created_at")),
                cardId, userId);
    }

    /** Brand, last 4 and expiry of one of the caller's cards (404 if it is not theirs). */
    public Map<String, Object> summary(String userId, String cardId) {
        CardRow c = requireCard(userId, cardId);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", c.id);
        m.put("brand", c.brand);
        m.put("last4", c.last4);
        m.put("expired", CardRules.expired(c.expMonth, c.expYear));
        return m;
    }

    // ------------------------------------------------------------------ add

    /** {pan, holder, expMonth, expYear, cvv}, already decrypted from the secure envelope. */
    public Map<String, Object> add(String userId, JsonNode body, String ip) {
        byte[] pan = digits(body.path("pan").asText(""));
        try {
            if (pan.length < 12 || pan.length > 19) {
                throw ApiException.badRequest("Card number must be 12 to 19 digits");
            }
            if (!CardRules.luhn(pan)) {
                throw ApiException.badRequest("Card number is not valid");
            }
            String brand = CardRules.brand(pan);
            String holder = body.path("holder").asText("").strip().replaceAll("\\s+", " ");
            if (!HOLDER.matcher(holder).matches()) {
                throw ApiException.badRequest("Name on card must be 2 to 26 letters");
            }
            int month = body.path("expMonth").asInt(0);
            int year = body.path("expYear").asInt(0);
            int thisYear = Year.now(ZoneOffset.UTC).getValue();
            if (month < 1 || month > 12 || year < thisYear || year > thisYear + 20) {
                throw ApiException.badRequest("Expiry date is not valid");
            }
            if (CardRules.expired(month, year)) {
                throw ApiException.badRequest("This card has expired");
            }
            // CVV: format check only, then it is gone (PCI DSS 3.3.1). No column exists for it.
            String cvv = body.path("cvv").asText("");
            if (!cvv.matches("\\d{" + CardRules.cvvLength(brand) + "}")) {
                throw ApiException.badRequest("Security code must be " + CardRules.cvvLength(brand) + " digits");
            }

            String fingerprint = keys.fingerprint(pan);
            Integer dup = jdbc.queryForObject("SELECT COUNT(*) FROM cards WHERE user_id = ? AND fingerprint = ?",
                    Integer.class, userId, fingerprint);
            if (dup != null && dup > 0) {
                throw ApiException.conflict("This card is already in your vault");
            }

            String id = "tok_" + Base64.getUrlEncoder().withoutPadding().encodeToString(Random.bytes(16));
            String kid = keys.activeKid();
            Aes.Sealed sealed = Aes.encrypt(keys.dek(kid), pan, aad(id, userId));
            String bin = new String(pan, 0, 6, StandardCharsets.US_ASCII);
            String last4 = new String(pan, pan.length - 4, 4, StandardCharsets.US_ASCII);
            long now = System.currentTimeMillis();
            try {
                jdbc.update("""
                        INSERT INTO cards (id, user_id, brand, bin, last4, exp_month, exp_year, holder,
                                           pan_length, pan_iv, pan_ct, kid, fingerprint, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        id, userId, brand, bin, last4, month, year, holder.toUpperCase(Locale.ROOT),
                        pan.length, b64(sealed.iv()), b64(sealed.ct()), kid, fingerprint, now);
            } catch (DuplicateKeyException e) {
                throw ApiException.conflict("This card is already in your vault"); // lost a race with itself
            }
            audit.record(userId, "card_added", ip, Map.of("card", id, "brand", brand, "last4", last4));
            return Map.of(
                    "id", id, "brand", brand, "bin", bin, "last4", last4,
                    "masked", mask(bin, last4, pan.length), "holder", holder.toUpperCase(Locale.ROOT),
                    "expMonth", month, "expYear", year, "createdAt", now);
        } finally {
            Arrays.fill(pan, (byte) 0);
        }
    }

    // ------------------------------------------------------------------ charge

    public Map<String, Object> charge(String userId, String cardId, BigDecimal amount, String currency, String ip) {
        if (amount == null || amount.signum() <= 0 || amount.scale() > 2 || amount.compareTo(MAX_AMOUNT) > 0) {
            throw ApiException.badRequest("Amount must be between 0.01 and 100000 with at most 2 decimals");
        }
        String cur = currency == null ? "INR" : currency.toUpperCase(Locale.ROOT);
        if (!CURRENCIES.contains(cur)) {
            throw ApiException.badRequest("Currency must be one of INR, USD, EUR, GBP");
        }
        long cents = amount.movePointRight(2).longValueExact();
        CardRow card = requireCard(userId, cardId);

        // Decrypt only in memory, "send" to the processor, then wipe.
        byte[] pan = decryptPan(card);
        String status;
        String reason = null;
        String authCode = null;
        try {
            if (CardRules.expired(card.expMonth, card.expYear)) {
                status = "declined";
                reason = "Card expired";
            } else if (Arrays.equals(pan, DECLINE_TEST_PAN.getBytes(StandardCharsets.US_ASCII))) {
                status = "declined";
                reason = "Do not honour (test card)";
            } else {
                status = "approved";
                authCode = authCode();
            }
        } finally {
            Arrays.fill(pan, (byte) 0);
        }

        String id = "ch_" + Base64.getUrlEncoder().withoutPadding().encodeToString(Random.bytes(12));
        long now = System.currentTimeMillis();
        jdbc.update("""
                INSERT INTO charges (id, card_id, user_id, amount_cents, currency, status, auth_code, reason, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, id, cardId, userId, cents, cur, status, authCode, reason, now);
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("card", cardId);
        detail.put("last4", card.last4);
        detail.put("amount", amount.toPlainString());
        detail.put("currency", cur);
        detail.put("status", status);
        audit.record(userId, "card_charged", ip, detail);
        return chargeJson(id, cents, cur, status, authCode, reason, now);
    }

    // ------------------------------------------------------------------ delete

    public void delete(String userId, String cardId, String ip) {
        CardRow card = requireCard(userId, cardId);
        jdbc.update("DELETE FROM cards WHERE id = ? AND user_id = ?", cardId, userId);
        audit.record(userId, "card_deleted", ip, Map.of("card", cardId, "last4", card.last4));
    }

    // ------------------------------------------------------------------ key rotation

    /**
     * Re-encrypts every card that is not under {@code kid} (PCI DSS 3.7). Each row is updated only if
     * it still has the kid it was read with, so a card changed meanwhile is simply picked up next pass.
     */
    public int reencryptAll(String kid) {
        int total = 0;
        for (int pass = 0; pass < 10; pass++) {
            List<CardRow> stale = jdbc.query("SELECT * FROM cards WHERE kid <> ?", CardService::row, kid);
            if (stale.isEmpty()) {
                return total;
            }
            for (CardRow card : stale) {
                byte[] pan = decryptPan(card);
                try {
                    Aes.Sealed sealed = Aes.encrypt(keys.dek(kid), pan, aad(card.id, card.userId));
                    total += jdbc.update("UPDATE cards SET pan_iv = ?, pan_ct = ?, kid = ? WHERE id = ? AND kid = ?",
                            b64(sealed.iv()), b64(sealed.ct()), kid, card.id, card.kid);
                } finally {
                    Arrays.fill(pan, (byte) 0);
                }
            }
        }
        return total;
    }

    // ------------------------------------------------------------------ helpers

    private record CardRow(String id, String userId, String brand, String bin, String last4, int panLength,
                           int expMonth, int expYear, String holder, String panIv, String panCt,
                           String kid, long createdAt) {}

    private CardRow requireCard(String userId, String cardId) {
        if (cardId == null || !CARD_ID.matcher(cardId).matches()) {
            throw ApiException.notFound();
        }
        // Scoped to the caller: someone else's card id gives the same 404 as a missing one (PCI 7.2).
        return jdbc.query("SELECT * FROM cards WHERE id = ? AND user_id = ?", CardService::row, cardId, userId)
                .stream().findFirst().orElseThrow(ApiException::notFound);
    }

    private byte[] decryptPan(CardRow card) {
        try {
            return Aes.decrypt(keys.dek(card.kid), Base64.getDecoder().decode(card.panIv),
                    Base64.getDecoder().decode(card.panCt), aad(card.id, card.userId));
        } catch (GeneralSecurityException e) {
            log.error("Card {} failed to decrypt (tampered row or wrong key)", card.id);
            throw new ApiException(500, "Card data could not be read");
        }
    }

    private static byte[] aad(String cardId, String userId) {
        return (cardId + "|" + userId).getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] digits(String text) {
        String d = text.replace(" ", "").replace("-", "");
        if (!d.chars().allMatch(c -> c >= '0' && c <= '9')) {
            return new byte[0];
        }
        return d.getBytes(StandardCharsets.US_ASCII);
    }

    /** PCI DSS 3.4.1: at most the first 6 and last 4 digits are shown. */
    static String mask(String bin, String last4, int length) {
        StringBuilder sb = new StringBuilder(bin);
        while (sb.length() < length - 4) {
            sb.append('•');
        }
        sb.append(last4);
        // Amex-style 15-digit numbers print as 4-6-5, everything else in groups of 4.
        int[] breaks = length == 15 ? new int[] {4, 10} : new int[] {4, 8, 12, 16};
        StringBuilder grouped = new StringBuilder();
        for (int i = 0, b = 0; i < sb.length(); i++) {
            if (b < breaks.length && i == breaks[b]) {
                grouped.append(' ');
                b++;
            }
            grouped.append(sb.charAt(i));
        }
        return grouped.toString();
    }

    private static String authCode() {
        String alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        byte[] r = Random.bytes(6);
        StringBuilder sb = new StringBuilder();
        for (byte b : r) {
            sb.append(alphabet.charAt((b & 0xff) % alphabet.length()));
        }
        return sb.toString();
    }

    private static Map<String, Object> chargeJson(String id, long cents, String currency, String status,
                                                  String authCode, String reason, long createdAt) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("amount", BigDecimal.valueOf(cents, 2).toPlainString());
        m.put("currency", currency);
        m.put("status", status);
        m.put("authCode", authCode);
        m.put("reason", reason);
        m.put("createdAt", createdAt);
        return m;
    }

    private static String b64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static CardRow row(ResultSet rs, int i) throws SQLException {
        return new CardRow(rs.getString("id"), rs.getString("user_id"), rs.getString("brand"), rs.getString("bin"),
                rs.getString("last4"), rs.getInt("pan_length"), rs.getInt("exp_month"), rs.getInt("exp_year"), rs.getString("holder"),
                rs.getString("pan_iv"), rs.getString("pan_ct"), rs.getString("kid"), rs.getLong("created_at"));
    }

    private static Map<String, Object> masked(ResultSet rs, int i) throws SQLException {
        CardRow c = row(rs, i);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", c.id);
        m.put("brand", c.brand);
        m.put("bin", c.bin);
        m.put("last4", c.last4);
        m.put("masked", mask(c.bin, c.last4, c.panLength));
        m.put("holder", c.holder);
        m.put("expMonth", c.expMonth);
        m.put("expYear", c.expYear);
        m.put("expired", CardRules.expired(c.expMonth, c.expYear));
        m.put("createdAt", c.createdAt);
        return m;
    }
}
