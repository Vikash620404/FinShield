package com.finshield.payments;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.finshield.audit.AuditService;
import com.finshield.crypto.Random;
import com.finshield.error.ApiException;
import com.finshield.users.PublicKeyService;
import com.finshield.users.PublicKeyService.UserKey;
import com.nimbusds.jose.jwk.RSAKey;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.text.ParseException;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * End-to-end encrypted payment requests (design doc module 4). The server is a relay: it checks
 * who sent the request (RSA signature with the sender's registered device key) and who may answer
 * it, but it cannot decrypt the amount or note. Only the receiver's and the sender's devices can.
 *
 * Signed bytes (UTF-8): "finshield-p2p-v1|" + toEmail + "|" + iv + "|" + ct + "|" + kTo + "|" + kFrom
 */
@Service
public class PaymentService {

    private static final Pattern ID = Pattern.compile("pr_[A-Za-z0-9_-]{22}");
    private static final Set<String> ANSWERS = Set.of("paid", "declined");
    private static final int MAX_CT_BYTES = 4096;

    private final JdbcTemplate jdbc;
    private final PublicKeyService keys;
    private final AuditService audit;
    private final ObjectMapper json;

    public PaymentService(JdbcTemplate jdbc, PublicKeyService keys, AuditService audit, ObjectMapper json) {
        this.jdbc = jdbc;
        this.keys = keys;
        this.audit = audit;
        this.json = json;
    }

    public static String signingInput(String toEmail, String iv, String ct, String kTo, String kFrom) {
        return "finshield-p2p-v1|" + toEmail + "|" + iv + "|" + ct + "|" + kTo + "|" + kFrom;
    }

    public Map<String, Object> send(String fromUserId, String toEmail, JsonNode envelope, String signature, String ip) {
        UserKey sender = keys.byId(fromUserId).orElseThrow(ApiException::notFound);
        if (sender.jwk() == null) {
            throw ApiException.badRequest("Register this device's public key first");
        }
        UserKey receiver = keys.byEmail(toEmail).filter(k -> k.jwk() != null)
                .orElseThrow(() -> new ApiException(404, "No FinShield user with P2P set up has that email"));
        if (receiver.userId().equals(fromUserId)) {
            throw ApiException.badRequest("You cannot send a request to yourself");
        }

        String iv = field(envelope, "iv");
        String ct = field(envelope, "ct");
        String kTo = field(envelope, "kTo");
        String kFrom = field(envelope, "kFrom");
        int modulusBytes = (sender.publicKey().getModulus().bitLength() + 7) / 8;
        if (b64Length(iv) != 12 || b64Length(ct) < 17 || b64Length(ct) > MAX_CT_BYTES
                || b64Length(kTo) != (receiver.publicKey().getModulus().bitLength() + 7) / 8
                || b64Length(kFrom) != modulusBytes) {
            throw ApiException.badRequest("Envelope fields have the wrong size");
        }
        byte[] sig = decode(signature, "signature");
        if (!verify(sender.publicKey(), signingInput(receiver.email(), iv, ct, kTo, kFrom), sig)) {
            throw ApiException.badRequest("Invalid signature");
        }

        String id = "pr_" + Base64.getUrlEncoder().withoutPadding().encodeToString(Random.bytes(16));
        long now = System.currentTimeMillis();
        jdbc.update("""
                INSERT INTO payment_requests (id, from_user, to_user, from_jwk, to_kid, envelope, signature, status,
                                              created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                id, fromUserId, receiver.userId(), sender.jwk().toJSONString(), receiver.thumbprint(),
                toJson(Map.of("iv", iv, "ct", ct, "kTo", kTo, "kFrom", kFrom)), signature, now, now);
        // The audit trail records that a request was sent and to whom, never what it says.
        audit.record(fromUserId, "payment_request_sent", ip, Map.of("request", id, "to", receiver.email()));
        return get(fromUserId, id);
    }

    public List<Map<String, Object>> inbox(String userId) {
        return jdbc.query(SELECT + " WHERE p.to_user = ? ORDER BY p.created_at DESC LIMIT 100", this::row, userId);
    }

    public List<Map<String, Object>> sent(String userId) {
        return jdbc.query(SELECT + " WHERE p.from_user = ? ORDER BY p.created_at DESC LIMIT 100", this::row, userId);
    }

    /** Only the receiver answers, and only once. Anyone else gets the same 404 as a missing request. */
    public Map<String, Object> answer(String userId, String id, String status, String ip) {
        if (status == null || !ANSWERS.contains(status)) {
            throw ApiException.badRequest("status must be paid or declined");
        }
        if (id == null || !ID.matcher(id).matches()) {
            throw ApiException.notFound();
        }
        Integer mine = jdbc.queryForObject("SELECT COUNT(*) FROM payment_requests WHERE id = ? AND to_user = ?",
                Integer.class, id, userId);
        if (mine == null || mine == 0) {
            throw ApiException.notFound();
        }
        int changed = jdbc.update("""
                UPDATE payment_requests SET status = ?, updated_at = ? WHERE id = ? AND to_user = ? AND status = 'pending'
                """, status, System.currentTimeMillis(), id, userId);
        if (changed == 0) {
            throw ApiException.conflict("This request was already answered");
        }
        audit.record(userId, "payment_request_" + status, ip, Map.of("request", id));
        return get(userId, id);
    }

    // ---------------------------------------------------------------- helpers

    private static final String SELECT = """
            SELECT p.*, f.email AS from_email, t.email AS to_email
            FROM payment_requests p
            JOIN users f ON f.id = p.from_user
            JOIN users t ON t.id = p.to_user
            """;

    private Map<String, Object> get(String userId, String id) {
        return jdbc.query(SELECT + " WHERE p.id = ? AND (p.from_user = ? OR p.to_user = ?)", this::row, id, userId, userId)
                .stream().findFirst().orElseThrow(ApiException::notFound);
    }

    private Map<String, Object> row(ResultSet rs, int i) throws SQLException {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", rs.getString("id"));
        m.put("from", rs.getString("from_email"));
        m.put("to", rs.getString("to_email"));
        try {
            RSAKey fromKey = RSAKey.parse(rs.getString("from_jwk"));
            m.put("fromJwk", fromKey.toJSONObject());
            m.put("fromThumbprint", fromKey.computeThumbprint("SHA-256").toString());
            m.put("envelope", json.readTree(rs.getString("envelope")));
        } catch (ParseException | JsonProcessingException | com.nimbusds.jose.JOSEException e) {
            throw new IllegalStateException("Corrupt payment request " + rs.getString("id"));
        }
        m.put("toKid", rs.getString("to_kid"));
        m.put("signature", rs.getString("signature"));
        m.put("status", rs.getString("status"));
        m.put("createdAt", rs.getLong("created_at"));
        m.put("updatedAt", rs.getLong("updated_at"));
        return m;
    }

    private static boolean verify(RSAPublicKey key, String input, byte[] sig) {
        try {
            Signature s = Signature.getInstance("SHA256withRSA");
            s.initVerify(key);
            s.update(input.getBytes(StandardCharsets.UTF_8));
            return s.verify(sig);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static String field(JsonNode envelope, String name) {
        JsonNode v = envelope == null ? null : envelope.get(name);
        if (v == null || !v.isTextual() || v.asText().isEmpty()) {
            throw ApiException.badRequest("envelope." + name + " is required");
        }
        decode(v.asText(), "envelope." + name);
        return v.asText();
    }

    private static byte[] decode(String b64, String name) {
        try {
            return Base64.getDecoder().decode(b64 == null ? "" : b64);
        } catch (IllegalArgumentException e) {
            throw ApiException.badRequest(name + " must be base64");
        }
    }

    private static int b64Length(String b64) {
        return Base64.getDecoder().decode(b64).length;
    }

    private String toJson(Object o) {
        try {
            return json.writeValueAsString(o);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }
}
