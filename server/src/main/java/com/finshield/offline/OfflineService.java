package com.finshield.offline;

import com.finshield.audit.AuditService;
import com.finshield.cards.CardService;
import com.finshield.crypto.Random;
import com.finshield.crypto.ServerKeys;
import com.finshield.error.ApiException;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.math.BigDecimal;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.text.ParseException;
import java.time.Duration;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Offline payment tokens (design doc module 5). While online, the customer gets an ES256 JWT, signed
 * with the server's ECDSA P-256 "offline" key, that promises up to a limit from one of their vault cards
 * until it expires (at most 24 h). A merchant verifies it with NO network, using only the public JWK
 * from /api/keys. Back online, the merchant redeems it here: once per token, never above the limit.
 */
@Service
public class OfflineService {

    public static final String ISSUER = "finshield-offline";
    public static final String TYPE = "offline-payment";
    /** A merchant who accepted a token just before it expired still has this long to redeem it. */
    static final Duration REDEEM_GRACE = Duration.ofHours(72);
    private static final Set<String> CURRENCIES = Set.of("INR", "USD", "EUR", "GBP");
    private static final BigDecimal MAX_LIMIT = new BigDecimal("50000");

    private final JdbcTemplate jdbc;
    private final ServerKeys keys;
    private final CardService cards;
    private final AuditService audit;

    public OfflineService(JdbcTemplate jdbc, ServerKeys keys, CardService cards, AuditService audit) {
        this.jdbc = jdbc;
        this.keys = keys;
        this.cards = cards;
        this.audit = audit;
    }

    // ---------------------------------------------------------------- issue

    public Map<String, Object> issue(String userId, String email, BigDecimal limit, String currency,
                                     Integer ttlMinutes, String cardId, String ip) {
        if (limit == null || limit.signum() <= 0 || limit.scale() > 2 || limit.compareTo(MAX_LIMIT) > 0) {
            throw ApiException.badRequest("Limit must be between 0.01 and 50000 with at most 2 decimals");
        }
        String cur = currency == null ? "INR" : currency.toUpperCase(Locale.ROOT);
        if (!CURRENCIES.contains(cur)) {
            throw ApiException.badRequest("Currency must be one of INR, USD, EUR, GBP");
        }
        int ttl = ttlMinutes == null ? 60 : ttlMinutes;
        if (ttl < 5 || ttl > 24 * 60) {
            throw ApiException.badRequest("Validity must be between 5 minutes and 24 hours");
        }
        Map<String, Object> card = cards.summary(userId, cardId); // 404 if not the caller's card
        if (Boolean.TRUE.equals(card.get("expired"))) {
            throw ApiException.badRequest("That card has expired");
        }

        long now = System.currentTimeMillis();
        long exp = now + Duration.ofMinutes(ttl).toMillis();
        String jti = "ot_" + Base64.getUrlEncoder().withoutPadding().encodeToString(Random.bytes(16));
        long cents = limit.movePointRight(2).longValueExact();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .subject(userId)
                .jwtID(jti)
                .issueTime(new Date(now / 1000 * 1000))
                .expirationTime(new Date(exp / 1000 * 1000))
                .claim("typ", TYPE)
                .claim("lim", limit.setScale(2).toPlainString())
                .claim("cur", cur)
                .claim("payer", email)
                .claim("card", card.get("brand") + " •• " + card.get("last4"))
                .build();
        String token = sign(claims);
        jdbc.update("""
                INSERT INTO offline_tokens (jti, user_id, card_id, amount_limit, currency, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """, jti, userId, cardId, cents, cur, exp / 1000 * 1000, now);
        audit.record(userId, "offline_token_issued", ip,
                Map.of("jti", jti, "limit", limit.toPlainString(), "currency", cur, "last4", card.get("last4")));
        Map<String, Object> out = new LinkedHashMap<>(get(userId, jti));
        out.put("token", token);
        return out;
    }

    public List<Map<String, Object>> mine(String userId) {
        return jdbc.query(SELECT + " WHERE t.user_id = ? ORDER BY t.created_at DESC LIMIT 50", this::row, userId);
    }

    public Map<String, Object> revoke(String userId, String jti, String ip) {
        get(userId, jti); // 404 unless it is the caller's
        int n = jdbc.update("""
                UPDATE offline_tokens SET revoked_at = ? WHERE jti = ? AND user_id = ? AND revoked_at IS NULL AND redeemed_at IS NULL
                """, System.currentTimeMillis(), jti, userId);
        if (n == 0) {
            throw ApiException.conflict("This token was already used or revoked");
        }
        audit.record(userId, "offline_token_revoked", ip, Map.of("jti", jti));
        return get(userId, jti);
    }

    // ---------------------------------------------------------------- redeem

    /** The merchant, back online, collects the payment. Exactly one redemption per token. */
    public Map<String, Object> redeem(String merchantUserId, String token, BigDecimal amount, String merchant, String ip) {
        JWTClaimsSet claims = verify(token);
        String jti = claims.getJWTID();
        long exp = claims.getExpirationTime().getTime();
        if (System.currentTimeMillis() > exp + REDEEM_GRACE.toMillis()) {
            throw ApiException.badRequest("This token expired too long ago to redeem");
        }
        BigDecimal limit = new BigDecimal(String.valueOf(claims.getClaim("lim")));
        if (amount == null || amount.signum() <= 0 || amount.scale() > 2) {
            throw ApiException.badRequest("Amount must be positive with at most 2 decimals");
        }
        if (amount.compareTo(limit) > 0) {
            throw ApiException.badRequest("Amount is above the token's limit of " + limit.toPlainString());
        }
        String shop = merchant == null || merchant.isBlank() ? "Merchant" : merchant.strip();
        if (shop.length() > 60) {
            shop = shop.substring(0, 60);
        }

        // Claim the token atomically first: of two simultaneous redemptions, exactly one gets here.
        long now = System.currentTimeMillis();
        int claimed = jdbc.update("""
                UPDATE offline_tokens SET redeemed_at = ?, redeemed_by = ?, merchant = ?, amount = ?
                WHERE jti = ? AND redeemed_at IS NULL AND revoked_at IS NULL
                """, now, merchantUserId, shop, amount.movePointRight(2).longValueExact(), jti);
        if (claimed == 0) {
            List<Map<String, Object>> rows = jdbc.queryForList(
                    "SELECT revoked_at, redeemed_at FROM offline_tokens WHERE jti = ?", jti);
            if (rows.isEmpty()) {
                throw new ApiException(404, "Unknown token (its card may have been removed)");
            }
            throw ApiException.conflict(rows.get(0).get("revoked_at") != null
                    ? "The customer revoked this token" : "This token has already been redeemed");
        }

        Map<String, Object> t = jdbc.queryForMap("SELECT user_id, card_id, currency FROM offline_tokens WHERE jti = ?", jti);
        String owner = (String) t.get("user_id");
        Map<String, Object> charge = cards.charge(owner, (String) t.get("card_id"), amount, (String) t.get("currency"), ip);
        jdbc.update("UPDATE offline_tokens SET charge_id = ? WHERE jti = ?", charge.get("id"), jti);
        audit.record(owner, "offline_token_redeemed", ip,
                Map.of("jti", jti, "merchant", shop, "amount", amount.toPlainString(), "status", charge.get("status")));
        if (!merchantUserId.equals(owner)) {
            audit.record(merchantUserId, "offline_token_collected", ip,
                    Map.of("jti", jti, "amount", amount.toPlainString(), "status", charge.get("status")));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("jti", jti);
        out.put("merchant", shop);
        out.put("payer", claims.getClaim("payer"));
        out.put("charge", charge);
        return out;
    }

    /** Signature (ES256 only, our key), issuer, type and token id. Expiry is checked by the caller. */
    JWTClaimsSet verify(String token) {
        try {
            SignedJWT jwt = SignedJWT.parse(token == null ? "" : token.trim());
            if (!JWSAlgorithm.ES256.equals(jwt.getHeader().getAlgorithm())
                    || !jwt.verify(new ECDSAVerifier(keys.offlinePublicKey()))) {
                throw ApiException.badRequest("Invalid offline token");
            }
            JWTClaimsSet c = jwt.getJWTClaimsSet();
            if (!ISSUER.equals(c.getIssuer()) || !TYPE.equals(c.getClaim("typ")) || c.getJWTID() == null
                    || c.getExpirationTime() == null || c.getClaim("lim") == null) {
                throw ApiException.badRequest("Invalid offline token");
            }
            return c;
        } catch (ParseException | JOSEException | IllegalStateException e) {
            throw ApiException.badRequest("Invalid offline token");
        }
    }

    // ---------------------------------------------------------------- helpers

    private String sign(JWTClaimsSet claims) {
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256)
                    .type(new JOSEObjectType("offline+jwt")).keyID("offline").build(), claims);
            jwt.sign(new ECDSASigner(keys.offlinePrivateKey()));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static final String SELECT = """
            SELECT t.*, c.brand, c.last4, m.email AS redeemed_by_email
            FROM offline_tokens t
            JOIN cards c ON c.id = t.card_id
            LEFT JOIN users m ON m.id = t.redeemed_by
            """;

    private Map<String, Object> get(String userId, String jti) {
        return jdbc.query(SELECT + " WHERE t.jti = ? AND t.user_id = ?", this::row, jti, userId)
                .stream().findFirst().orElseThrow(ApiException::notFound);
    }

    private Map<String, Object> row(ResultSet rs, int i) throws SQLException {
        Map<String, Object> m = new LinkedHashMap<>();
        long exp = rs.getLong("expires_at");
        long redeemed = rs.getLong("redeemed_at");
        boolean isRedeemed = !rs.wasNull();
        long revoked = rs.getLong("revoked_at");
        boolean isRevoked = !rs.wasNull();
        String status = isRedeemed ? "redeemed" : isRevoked ? "revoked"
                : exp < System.currentTimeMillis() ? "expired" : "active";
        m.put("jti", rs.getString("jti"));
        m.put("status", status);
        m.put("limit", BigDecimal.valueOf(rs.getLong("amount_limit"), 2).toPlainString());
        m.put("currency", rs.getString("currency"));
        m.put("card", rs.getString("brand") + " •• " + rs.getString("last4"));
        m.put("cardId", rs.getString("card_id"));
        m.put("expiresAt", exp);
        m.put("createdAt", rs.getLong("created_at"));
        if (isRedeemed) {
            m.put("redeemedAt", redeemed);
            m.put("merchant", rs.getString("merchant"));
            m.put("amount", BigDecimal.valueOf(rs.getLong("amount"), 2).toPlainString());
            m.put("redeemedBy", rs.getString("redeemed_by_email"));
        }
        if (isRevoked) {
            m.put("revokedAt", revoked);
        }
        return m;
    }
}
