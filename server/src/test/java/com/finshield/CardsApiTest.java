package com.finshield;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.finshield.cards.CardService;
import com.finshield.crypto.Random;
import com.finshield.crypto.VaultKeys;
import com.finshield.support.TestDatabase;
import com.nimbusds.jose.jwk.RSAKey;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.interfaces.RSAPublicKey;
import java.time.YearMonth;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * Phase 2 Card Vault tests. The test plays the app: it builds real secure envelopes with the
 * server's published transport key, exactly as the Flutter client does.
 */
@SpringBootTest
@AutoConfigureMockMvc
class CardsApiTest {

    private static final String PASSWORD = "CorrectHorse42battery";
    private static final String VISA = "4242424242424242";
    private static final String AMEX = "378282246310005";
    private static final String DECLINED = "4000000000000002";
    private static final int NEXT_YEAR = YearMonth.now().getYear() + 1;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws Exception {
        Path tmp = Files.createTempDirectory("finshield-cards-test");
        TestDatabase.register(r);
        r.add("finshield.keys-dir", () -> tmp.resolve("keys").toString());
        r.add("finshield.cert-dir", () -> tmp.resolve("certs").toString());
        r.add("finshield.security.login-rate-limit", () -> "1000");
    }

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired JdbcTemplate jdbc;
    @Autowired CardService cardService;
    @Autowired VaultKeys vaultKeys;

    // ------------------------------------------------------------ add

    @Test
    void addCardThroughSecureEnvelopeReturnsOnlyATokenAndMaskedData() throws Exception {
        String token = newUser();
        Envelope env = envelope("POST /api/cards", card(VISA, "123"));
        MockHttpServletResponse res = call(post("/api/cards"), env.request, token);
        assertThat(res.getStatus()).isEqualTo(201);

        assertThat(res.getContentAsString()).doesNotContain("4242424242424242").doesNotContain("\"id\"");
        JsonNode card = env.openResponse(body(res), "POST /api/cards|response");
        assertThat(card.get("id").asText()).startsWith("tok_");
        assertThat(card.get("brand").asText()).isEqualTo("visa");
        assertThat(card.get("last4").asText()).isEqualTo("4242");
        assertThat(card.get("masked").asText()).isEqualTo("4242 42•• •••• 4242");
        assertThat(card.toString()).doesNotContain(VISA).doesNotContain("cvv");

        JsonNode list = body(call(get("/api/cards"), null, token));
        assertThat(list).hasSize(1);
        assertThat(list.get(0).get("masked").asText()).isEqualTo("4242 42•• •••• 4242");
        assertThat(list.toString()).doesNotContain(VISA);
    }

    @Test
    void databaseRowHoldsNoCardNumberOrCvvInClear() throws Exception {
        String token = newUser();
        String id = addCard(token, card(VISA, "987"));
        Map<String, Object> row = jdbc.queryForMap("SELECT * FROM cards WHERE id = ?", id);
        assertThat(row.toString()).doesNotContain(VISA).doesNotContain("987");
        assertThat(row).doesNotContainKey("cvv");
        assertThat(row.get("kid").toString()).startsWith("dek-");
        assertThat(Base64.getDecoder().decode((String) row.get("pan_iv"))).hasSize(12);
        assertThat(Base64.getDecoder().decode((String) row.get("pan_ct"))).hasSize(16 + 16); // PAN + GCM tag
        assertThat((String) row.get("fingerprint")).hasSize(64);
    }

    @Test
    void sameCardEncryptsDifferentlyForDifferentUsers() throws Exception {
        String a = addCard(newUser(), card(VISA, "123"));
        String b = addCard(newUser(), card(VISA, "123"));
        String ctA = jdbc.queryForObject("SELECT pan_ct FROM cards WHERE id = ?", String.class, a);
        String ctB = jdbc.queryForObject("SELECT pan_ct FROM cards WHERE id = ?", String.class, b);
        assertThat(ctA).isNotEqualTo(ctB); // fresh IV every time
    }

    @Test
    void plaintextCardNumberIsRejected() throws Exception {
        MockHttpServletResponse res = call(post("/api/cards"), card(VISA, "123"), newUser());
        assertThat(res.getStatus()).isEqualTo(400);
        assertThat(body(res).get("error").asText()).contains("secure envelope");
    }

    @Test
    void replayedEnvelopeIsRejected() throws Exception {
        String token = newUser();
        Envelope env = envelope("POST /api/cards", card(VISA, "123"));
        assertThat(call(post("/api/cards"), env.request, token).getStatus()).isEqualTo(201);
        assertThat(call(post("/api/cards"), env.request, token).getStatus()).isEqualTo(409);
    }

    @Test
    void envelopeMadeForAnotherEndpointIsRejected() throws Exception {
        Envelope env = envelope("POST /api/payments/requests", card(VISA, "123"));
        assertThat(call(post("/api/cards"), env.request, newUser()).getStatus()).isEqualTo(400);
    }

    @Test
    void tamperedEnvelopeIsRejected() throws Exception {
        Envelope env = envelope("POST /api/cards", card(VISA, "123"));
        @SuppressWarnings("unchecked")
        Map<String, Object> secure = (Map<String, Object>) env.request.get("secure");
        byte[] ct = Base64.getDecoder().decode((String) secure.get("ct"));
        ct[5] ^= 1;
        secure.put("ct", Base64.getEncoder().encodeToString(ct));
        MockHttpServletResponse res = call(post("/api/cards"), env.request, newUser());
        assertThat(res.getStatus()).isEqualTo(400);
        assertThat(body(res).get("error").asText()).isEqualTo("Invalid secure envelope");
    }

    @Test
    void oldEnvelopeIsRejected() throws Exception {
        Envelope env = envelope("POST /api/cards", card(VISA, "123"), System.currentTimeMillis() - 6 * 60_000);
        assertThat(call(post("/api/cards"), env.request, newUser()).getStatus()).isEqualTo(400);
    }

    @Test
    void invalidCardsAreRejected() throws Exception {
        String token = newUser();
        assertThat(tryAdd(token, card("4242424242424241", "123"))).isEqualTo(400); // Luhn
        Map<String, Object> expired = card(VISA, "123");
        expired.put("expYear", YearMonth.now().getYear() - 1);
        assertThat(tryAdd(token, expired)).isEqualTo(400);
        assertThat(tryAdd(token, card(VISA, "12"))).isEqualTo(400);    // CVV too short
        assertThat(tryAdd(token, card(AMEX, "123"))).isEqualTo(400);   // Amex needs 4 digits
        Map<String, Object> badName = card(VISA, "123");
        badName.put("holder", "<script>");
        assertThat(tryAdd(token, badName)).isEqualTo(400);
        assertThat(tryAdd(token, card(AMEX, "1234"))).isEqualTo(201);
    }

    @Test
    void duplicateCardIsRejected() throws Exception {
        String token = newUser();
        addCard(token, card(VISA, "123"));
        assertThat(tryAdd(token, card(VISA, "456"))).isEqualTo(409);
    }

    @Test
    void addingCardNeedsAnAccessToken() throws Exception {
        Envelope env = envelope("POST /api/cards", card(VISA, "123"));
        assertThat(call(post("/api/cards"), env.request, null).getStatus()).isEqualTo(401);
    }

    // ------------------------------------------------------------ access control

    @Test
    void otherUsersCannotSeeChargeOrDeleteMyCard() throws Exception {
        String owner = newUser();
        String id = addCard(owner, card(VISA, "123"));
        String other = newUser();
        assertThat(body(call(get("/api/cards"), null, other))).isEmpty();
        assertThat(call(post("/api/cards/" + id + "/charge"), Map.of("amount", 10), other).getStatus()).isEqualTo(404);
        assertThat(call(get("/api/cards/" + id + "/charges"), null, other).getStatus()).isEqualTo(404);
        assertThat(call(delete("/api/cards/" + id), null, other).getStatus()).isEqualTo(404);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM cards WHERE id = ?", Integer.class, id)).isEqualTo(1);
    }

    // ------------------------------------------------------------ charge

    @Test
    void chargeDecryptsInMemoryAndAuditsLast4Only() throws Exception {
        String token = newUser();
        String id = addCard(token, card(VISA, "123"));
        MockHttpServletResponse res = call(post("/api/cards/" + id + "/charge"), Map.of("amount", 499.99, "currency", "INR"), token);
        assertThat(res.getStatus()).isEqualTo(200);
        JsonNode charge = body(res);
        assertThat(charge.get("status").asText()).isEqualTo("approved");
        assertThat(charge.get("authCode").asText()).matches("[A-Z0-9]{6}");
        assertThat(charge.get("amount").asText()).isEqualTo("499.99");

        JsonNode history = body(call(get("/api/cards/" + id + "/charges"), null, token));
        assertThat(history).hasSize(1);

        String audit = jdbc.queryForList("SELECT detail::text FROM audit WHERE event = 'card_charged' AND detail->>'card' = ?",
                String.class, id).get(0);
        assertThat(audit).contains("4242").doesNotContain(VISA);
    }

    @Test
    void declineTestCardIsDeclined() throws Exception {
        String token = newUser();
        String id = addCard(token, card(DECLINED, "123"));
        JsonNode charge = body(call(post("/api/cards/" + id + "/charge"), Map.of("amount", 10), token));
        assertThat(charge.get("status").asText()).isEqualTo("declined");
        assertThat(charge.has("authCode")).isFalse();
    }

    @Test
    void invalidAmountsAreRejected() throws Exception {
        String token = newUser();
        String id = addCard(token, card(VISA, "123"));
        assertThat(call(post("/api/cards/" + id + "/charge"), Map.of("amount", 0), token).getStatus()).isEqualTo(400);
        assertThat(call(post("/api/cards/" + id + "/charge"), Map.of("amount", -5), token).getStatus()).isEqualTo(400);
        assertThat(call(post("/api/cards/" + id + "/charge"), Map.of("amount", 1.234), token).getStatus()).isEqualTo(400);
        assertThat(call(post("/api/cards/" + id + "/charge"), Map.of("amount", 1_000_000), token).getStatus()).isEqualTo(400);
        assertThat(call(post("/api/cards/" + id + "/charge"), Map.of("amount", 5, "currency", "XYZ"), token).getStatus()).isEqualTo(400);
    }

    // ------------------------------------------------------------ delete and rotation

    @Test
    void deleteRemovesTheCard() throws Exception {
        String token = newUser();
        String id = addCard(token, card(VISA, "123"));
        assertThat(call(delete("/api/cards/" + id), null, token).getStatus()).isEqualTo(204);
        assertThat(call(delete("/api/cards/" + id), null, token).getStatus()).isEqualTo(404);
        assertThat(body(call(get("/api/cards"), null, token))).isEmpty();
    }

    @Test
    void keyRotationReencryptsCardsAndTheyStillWork() throws Exception {
        String token = newUser();
        String id = addCard(token, card(VISA, "123"));
        String before = jdbc.queryForObject("SELECT pan_ct FROM cards WHERE id = ?", String.class, id);

        String kid = vaultKeys.rotate();
        cardService.reencryptAll(kid);

        Map<String, Object> row = jdbc.queryForMap("SELECT kid, pan_ct FROM cards WHERE id = ?", id);
        assertThat(row.get("kid")).isEqualTo(kid);
        assertThat(row.get("pan_ct")).isNotEqualTo(before);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM cards WHERE kid <> ?", Integer.class, kid)).isZero();
        JsonNode charge = body(call(post("/api/cards/" + id + "/charge"), Map.of("amount", 1), token));
        assertThat(charge.get("status").asText()).isEqualTo("approved");
    }

    @Test
    void rowCopiedToAnotherUserDoesNotDecrypt() throws Exception {
        String victim = newUser();
        String victimCard = addCard(victim, card(VISA, "123"));
        String attacker = newUser();
        String attackerCard = addCard(attacker, card(AMEX, "1234"));
        // Simulate an attacker with database write access pasting the victim's ciphertext into their own row.
        jdbc.update("""
                UPDATE cards SET pan_iv = v.pan_iv, pan_ct = v.pan_ct, kid = v.kid
                FROM (SELECT pan_iv, pan_ct, kid FROM cards WHERE id = ?) v WHERE cards.id = ?
                """, victimCard, attackerCard);
        MockHttpServletResponse res = call(post("/api/cards/" + attackerCard + "/charge"), Map.of("amount", 1), attacker);
        assertThat(res.getStatus()).isEqualTo(500); // AAD binds ciphertext to card id + user id
        assertThat(res.getContentAsString()).doesNotContain(VISA);
    }

    // ------------------------------------------------------------ helpers

    private Map<String, Object> card(String pan, String cvv) {
        Map<String, Object> m = new HashMap<>();
        m.put("pan", pan);
        m.put("holder", "Ada Lovelace");
        m.put("expMonth", 12);
        m.put("expYear", NEXT_YEAR);
        m.put("cvv", cvv);
        return m;
    }

    private String addCard(String token, Map<String, Object> card) throws Exception {
        Envelope env = envelope("POST /api/cards", card);
        MockHttpServletResponse res = call(post("/api/cards"), env.request, token);
        assertThat(res.getStatus()).as(res.getContentAsString()).isEqualTo(201);
        return env.openResponse(body(res), "POST /api/cards|response").get("id").asText();
    }

    private int tryAdd(String token, Map<String, Object> card) throws Exception {
        return call(post("/api/cards"), envelope("POST /api/cards", card).request, token).getStatus();
    }

    /** What the app does: random AES key + IV, AES-GCM with AAD, key wrapped with RSA-OAEP. */
    private final class Envelope {
        final Map<String, Object> request;
        final byte[] key;

        Envelope(Map<String, Object> request, byte[] key) {
            this.request = request;
            this.key = key;
        }

        JsonNode openResponse(JsonNode res, String aad) throws Exception {
            JsonNode s = res.get("secure");
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, Base64.getDecoder().decode(s.get("iv").asText())));
            c.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
            return json.readTree(c.doFinal(Base64.getDecoder().decode(s.get("ct").asText())));
        }
    }

    private Envelope envelope(String aad, Map<String, Object> body) throws Exception {
        return envelope(aad, body, System.currentTimeMillis());
    }

    private Envelope envelope(String aad, Map<String, Object> body, long ts) throws Exception {
        JsonNode jwk = body(call(get("/api/keys"), null, null)).get("transport");
        RSAPublicKey transport = RSAKey.parse(jwk.toString()).toRSAPublicKey();

        byte[] key = Random.bytes(32);
        byte[] iv = Random.bytes(12);
        byte[] plain = json.writeValueAsBytes(Map.of("ts", ts, "nonce", UUID.randomUUID().toString(), "body", body));
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        aes.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
        byte[] ct = aes.doFinal(plain);
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding");
        rsa.init(Cipher.ENCRYPT_MODE, transport);
        byte[] wrapped = rsa.doFinal(key);

        Base64.Encoder b64 = Base64.getEncoder();
        Map<String, Object> secure = new HashMap<>();
        secure.put("v", 1);
        secure.put("kid", "transport");
        secure.put("k", b64.encodeToString(wrapped));
        secure.put("iv", b64.encodeToString(iv));
        secure.put("ct", b64.encodeToString(ct));
        return new Envelope(Map.of("secure", secure), key);
    }

    private String newUser() throws Exception {
        String email = "card-" + UUID.randomUUID() + "@example.com";
        assertThat(call(post("/api/auth/register"), Map.of("email", email, "password", PASSWORD), null).getStatus()).isEqualTo(201);
        MockHttpServletResponse res = call(post("/api/auth/login"), Map.of("email", email, "password", PASSWORD, "deviceName", "Test"), null);
        return body(res).get("accessToken").asText();
    }

    private MockHttpServletResponse call(MockHttpServletRequestBuilder req, Object body, String accessToken) throws Exception {
        if (body != null) {
            req.contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(body));
        }
        if (accessToken != null) {
            req.header("Authorization", "Bearer " + accessToken);
        }
        MockHttpServletResponse res = mvc.perform(req).andReturn().getResponse();
        res.setCharacterEncoding(StandardCharsets.UTF_8.name());
        return res;
    }

    private JsonNode body(MockHttpServletResponse res) throws Exception {
        return json.readTree(res.getContentAsString());
    }
}
