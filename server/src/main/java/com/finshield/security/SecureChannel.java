package com.finshield.security;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.finshield.crypto.Aes;
import com.finshield.crypto.ServerKeys;
import com.finshield.error.ApiException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

/**
 * App-level hybrid encryption on top of TLS (design doc section 5, "Secure envelope").
 *
 * Request:  {"secure": {"v":1, "kid":"transport", "k":..., "iv":..., "ct":...}}
 *   k  = RSA-OAEP(server transport public key, random AES-256 key)
 *   ct = AES-256-GCM(key, iv, {"ts":ms, "nonce":"...", "body":{...}}), AAD = "METHOD /path"
 * Response: {"secure": {"v":1, "iv":..., "ct":...}}: same AES key, new IV, AAD = "METHOD /path|response".
 *
 * Old timestamps and repeated nonces are refused, so a captured envelope cannot be replayed,
 * and the AAD stops it from being sent to a different endpoint.
 */
@Component
public class SecureChannel {

    static final Duration MAX_AGE = Duration.ofMinutes(5);
    private static final int MAX_NONCES = 200_000;

    /** A decrypted request. Pass it to {@link #seal} (or {@link #discard}) to wipe its key. */
    public static final class Opened {
        private final JsonNode body;
        private final byte[] key;
        private final String aad;

        Opened(JsonNode body, byte[] key, String aad) {
            this.body = body;
            this.key = key;
            this.aad = aad;
        }

        public JsonNode body() { return body; }
    }

    private final ServerKeys keys;
    private final ObjectMapper json;
    private final Map<String, Long> seenNonces = new ConcurrentHashMap<>();

    public SecureChannel(ServerKeys keys, ObjectMapper json) {
        this.keys = keys;
        this.json = json;
    }

    public Opened open(JsonNode request, String method, String path) {
        JsonNode env = request == null ? null : request.get("secure");
        if (env == null || !env.isObject()) {
            throw ApiException.badRequest("This endpoint only accepts a secure envelope");
        }
        if (env.path("v").asInt() != 1 || !"transport".equals(env.path("kid").asText())) {
            throw ApiException.badRequest("Unsupported envelope version or key");
        }
        String aad = method + " " + path;
        byte[] aesKey = null;
        byte[] plain = null;
        boolean ok = false;
        try {
            byte[] wrapped = b64(env, "k");
            byte[] iv = b64(env, "iv");
            byte[] ct = b64(env, "ct");
            Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding");
            rsa.init(Cipher.DECRYPT_MODE, keys.transportPrivateKey());
            aesKey = rsa.doFinal(wrapped);
            if (aesKey.length != 32) {
                throw new GeneralSecurityException("AES key must be 256 bits");
            }
            plain = Aes.decrypt(new SecretKeySpec(aesKey, "AES"), iv, ct, aad.getBytes(StandardCharsets.UTF_8));
            JsonNode inner = json.readTree(plain);
            if (inner == null || !inner.path("body").isObject()) {
                throw new GeneralSecurityException("No body");
            }
            checkFreshness(inner);
            ok = true;
            return new Opened(inner.get("body"), aesKey, aad);
        } catch (GeneralSecurityException | IOException | IllegalArgumentException e) {
            // One generic message for every failure: no padding / tag / format oracle.
            throw ApiException.badRequest("Invalid secure envelope");
        } finally {
            if (plain != null) {
                Arrays.fill(plain, (byte) 0);
            }
            if (!ok && aesKey != null) {
                Arrays.fill(aesKey, (byte) 0);
            }
        }
    }

    /** Encrypts the response for the app with the request's AES key, then wipes that key. */
    public Map<String, Object> seal(Opened channel, Object response) {
        byte[] plain = null;
        try {
            plain = json.writeValueAsBytes(response);
            Aes.Sealed s = Aes.encrypt(new SecretKeySpec(channel.key, "AES"), plain,
                    (channel.aad + "|response").getBytes(StandardCharsets.UTF_8));
            Base64.Encoder b64 = Base64.getEncoder();
            return Map.of("secure", Map.of("v", 1, "iv", b64.encodeToString(s.iv()), "ct", b64.encodeToString(s.ct())));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        } finally {
            if (plain != null) {
                Arrays.fill(plain, (byte) 0);
            }
            discard(channel);
        }
    }

    /** Wipes the request's AES key; use it when the request fails before a response is sealed. */
    public void discard(Opened channel) {
        Arrays.fill(channel.key, (byte) 0);
    }

    private void checkFreshness(JsonNode inner) {
        long now = System.currentTimeMillis();
        JsonNode ts = inner.get("ts");
        String nonce = inner.path("nonce").asText("");
        if (ts == null || !ts.canConvertToLong() || nonce.length() < 16 || nonce.length() > 128) {
            throw ApiException.badRequest("Invalid secure envelope");
        }
        if (Math.abs(now - ts.asLong()) > MAX_AGE.toMillis()) {
            throw ApiException.badRequest("Request expired; check the device clock");
        }
        if (seenNonces.size() > MAX_NONCES) {
            seenNonces.values().removeIf(expiry -> expiry < now);
            if (seenNonces.size() > MAX_NONCES) {
                throw new ApiException(429, "Too many requests");
            }
        }
        // Remember the nonce for longer than an envelope can be valid.
        if (seenNonces.putIfAbsent(nonce, now + 2 * MAX_AGE.toMillis()) != null) {
            throw ApiException.conflict("Replayed request");
        }
    }

    private static byte[] b64(JsonNode env, String field) {
        JsonNode v = env.get(field);
        if (v == null || !v.isTextual()) {
            throw new IllegalArgumentException(field);
        }
        return Base64.getDecoder().decode(v.asText());
    }
}
