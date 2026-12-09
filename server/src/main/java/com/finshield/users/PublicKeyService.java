package com.finshield.users;

import com.finshield.audit.AuditService;
import com.finshield.error.ApiException;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.RSAKey;
import java.math.BigInteger;
import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Device public keys for P2P payment requests. Each device makes its own RSA key pair; the private
 * half never leaves the device. The server only stores the public JWK and its RFC 7638 thumbprint,
 * which both apps show (and put in a QR code) so people can compare it in person.
 */
@Service
public class PublicKeyService {

    public record UserKey(String userId, String email, RSAKey jwk, String thumbprint) {

        public RSAPublicKey publicKey() {
            try {
                return jwk.toRSAPublicKey();
            } catch (JOSEException e) {
                throw new IllegalStateException(e);
            }
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("email", email);
            m.put("jwk", jwk.toJSONObject());
            m.put("thumbprint", thumbprint);
            return m;
        }
    }

    private static final BigInteger F4 = BigInteger.valueOf(65537);

    private final JdbcTemplate jdbc;
    private final AuditService audit;

    public PublicKeyService(JdbcTemplate jdbc, AuditService audit) {
        this.jdbc = jdbc;
        this.audit = audit;
    }

    /** Registers (or replaces) the caller's device key. Returns its thumbprint. */
    public Map<String, Object> register(String userId, Object jwkJson, String ip) {
        RSAKey key = parsePublic(jwkJson);
        String thumbprint = thumbprint(key);
        String old = jdbc.queryForObject("SELECT public_key_thumbprint FROM users WHERE id = ?", String.class, userId);
        if (!thumbprint.equals(old)) {
            jdbc.update("UPDATE users SET public_key_jwk = ?, public_key_thumbprint = ? WHERE id = ?",
                    key.toJSONString(), thumbprint, userId);
            audit.record(userId, old == null ? "p2p_key_registered" : "p2p_key_changed", ip,
                    Map.of("thumbprint", thumbprint));
        }
        return Map.of("thumbprint", thumbprint, "changed", !thumbprint.equals(old));
    }

    public Optional<UserKey> byEmail(String email) {
        if (email == null) {
            return Optional.empty();
        }
        return jdbc.query("SELECT id, email, public_key_jwk, public_key_thumbprint FROM users WHERE email = ?",
                        (rs, i) -> row(rs.getString("id"), rs.getString("email"), rs.getString("public_key_jwk"),
                                rs.getString("public_key_thumbprint")),
                        email.trim().toLowerCase(Locale.ROOT))
                .stream().filter(u -> u != null).findFirst();
    }

    public Optional<UserKey> byId(String userId) {
        return jdbc.query("SELECT id, email, public_key_jwk, public_key_thumbprint FROM users WHERE id = ?",
                        (rs, i) -> row(rs.getString("id"), rs.getString("email"), rs.getString("public_key_jwk"),
                                rs.getString("public_key_thumbprint")),
                        userId)
                .stream().filter(u -> u != null).findFirst();
    }

    /** Accepts only a public RSA key of 2048 to 4096 bits with exponent 65537. */
    static RSAKey parsePublic(Object jwkJson) {
        if (!(jwkJson instanceof Map<?, ?> map)) {
            throw ApiException.badRequest("jwk must be a JSON object");
        }
        RSAKey key;
        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> m = (Map<String, Object>) map;
            key = RSAKey.parse(m);
        } catch (ParseException | ClassCastException e) {
            throw ApiException.badRequest("jwk is not a valid RSA JWK");
        }
        if (key.isPrivate()) {
            throw ApiException.badRequest("Send only the public key; the private key must never leave the device");
        }
        int bits;
        BigInteger e;
        try {
            RSAPublicKey pub = key.toRSAPublicKey();
            bits = pub.getModulus().bitLength();
            e = pub.getPublicExponent();
        } catch (JOSEException ex) {
            throw ApiException.badRequest("jwk is not a valid RSA JWK");
        }
        if (bits < 2048 || bits > 4096 || !F4.equals(e)) {
            throw ApiException.badRequest("Key must be RSA 2048 to 4096 bits with exponent 65537");
        }
        // Keep only n and e: drop kid, use, alg or anything else the client sent.
        return new RSAKey.Builder(key.getModulus(), key.getPublicExponent()).build();
    }

    static String thumbprint(RSAKey key) {
        try {
            return key.computeThumbprint("SHA-256").toString();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static UserKey row(String id, String email, String jwk, String thumbprint) {
        if (jwk == null) {
            return new UserKey(id, email, null, null);
        }
        try {
            return new UserKey(id, email, RSAKey.parse(jwk), thumbprint);
        } catch (ParseException e) {
            throw new IllegalStateException("Stored JWK is corrupt for user " + id);
        }
    }
}
