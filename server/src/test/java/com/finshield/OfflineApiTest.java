package com.finshield;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.finshield.cards.CardService;
import com.finshield.crypto.ServerKeys;
import com.finshield.support.TestDatabase;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.YearMonth;
import java.util.Date;
import java.util.Map;
import java.util.UUID;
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

/** Phase 5: offline payment tokens (ES256). */
@SpringBootTest
@AutoConfigureMockMvc
class OfflineApiTest {

    private static final String PASSWORD = "CorrectHorse42battery";

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws Exception {
        Path tmp = Files.createTempDirectory("finshield-offline-test");
        TestDatabase.register(r);
        r.add("finshield.keys-dir", () -> tmp.resolve("keys").toString());
        r.add("finshield.cert-dir", () -> tmp.resolve("certs").toString());
        r.add("finshield.security.login-rate-limit", () -> "1000");
    }

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired JdbcTemplate jdbc;
    @Autowired CardService cards;
    @Autowired ServerKeys keys;

    private record User(String id, String email, String token, String cardId) {}

    @Test
    void tokenIsES256AndVerifiesWithOnlyThePublishedPublicKey() throws Exception {
        User alice = user("4242424242424242");
        JsonNode issued = issue(alice, "500.00", 60);
        String token = issued.get("token").asText();

        // A merchant with no network: only the JWK cached from /api/keys.
        JsonNode jwk = body(call(get("/api/keys"), null, null)).get("offline");
        ECKey pub = ECKey.parse(jwk.toString());
        assertThat(pub.isPrivate()).isFalse();
        SignedJWT jwt = SignedJWT.parse(token);
        assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);
        assertThat(jwt.verify(new ECDSAVerifier(pub))).isTrue();
        JWTClaimsSet c = jwt.getJWTClaimsSet();
        assertThat(c.getIssuer()).isEqualTo("finshield-offline");
        assertThat(c.getClaim("typ")).isEqualTo("offline-payment");
        assertThat(c.getClaim("lim")).isEqualTo("500.00");
        assertThat(c.getExpirationTime().getTime() - System.currentTimeMillis()).isBetween(3_500_000L, 3_600_000L);
        assertThat(token).doesNotContain("4242424242424242");
        assertThat(c.getClaim("card").toString()).endsWith("4242");
    }

    @Test
    void overLimitIsRejectedAndSecondRedemptionIsRejected() throws Exception {
        User alice = user("4242424242424242"), shop = user("5555555555554444");
        String token = issue(alice, "300.00", 60).get("token").asText();

        assertThat(redeem(shop, token, "300.01").getStatus()).isEqualTo(400);
        MockHttpServletResponse ok = redeem(shop, token, "249.99");
        assertThat(ok.getStatus()).as(ok.getContentAsString()).isEqualTo(200);
        JsonNode r = body(ok);
        assertThat(r.get("charge").get("status").asText()).isEqualTo("approved");
        assertThat(r.get("payer").asText()).isEqualTo(alice.email);

        MockHttpServletResponse again = redeem(shop, token, "1.00");
        assertThat(again.getStatus()).isEqualTo(409);
        assertThat(body(again).get("error").asText()).isEqualTo("This token has already been redeemed");

        // Alice's card was charged once; her list shows who collected what.
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM charges WHERE card_id = ?", Integer.class, alice.cardId)).isEqualTo(1);
        JsonNode mine = body(call(get("/api/offline/tokens"), null, alice.token)).get(0);
        assertThat(mine.get("status").asText()).isEqualTo("redeemed");
        assertThat(mine.get("amount").asText()).isEqualTo("249.99");
        assertThat(mine.get("redeemedBy").asText()).isEqualTo(shop.email);
    }

    @Test
    void revokedTokenCannotBeRedeemed() throws Exception {
        User alice = user("4242424242424242"), shop = user("5555555555554444");
        JsonNode issued = issue(alice, "100.00", 60);
        String jti = issued.get("jti").asText();
        assertThat(call(delete("/api/offline/tokens/" + jti), null, shop.token).getStatus()).isEqualTo(404); // not hers
        assertThat(call(delete("/api/offline/tokens/" + jti), null, alice.token).getStatus()).isEqualTo(200);
        assertThat(call(delete("/api/offline/tokens/" + jti), null, alice.token).getStatus()).isEqualTo(409);
        MockHttpServletResponse res = redeem(shop, issued.get("token").asText(), "10.00");
        assertThat(res.getStatus()).isEqualTo(409);
        assertThat(body(res).get("error").asText()).isEqualTo("The customer revoked this token");
    }

    @Test
    void tamperedOrForeignTokensAreRejected() throws Exception {
        User alice = user("4242424242424242"), shop = user("5555555555554444");
        String token = issue(alice, "100.00", 60).get("token").asText();
        String[] parts = token.split("\\.");
        JWTClaimsSet raised = new JWTClaimsSet.Builder(SignedJWT.parse(token).getJWTClaimsSet()).claim("lim", "100000.00").build();
        String tampered = parts[0] + "." + com.nimbusds.jose.util.Base64URL.encode(raised.toString()) + "." + parts[2];
        assertThat(redeem(shop, tampered, "5000.00").getStatus()).isEqualTo(400);

        // Signed with an attacker's own P-256 key, same claims.
        ECKey attacker = new ECKeyGenerator(Curve.P_256).generate();
        SignedJWT forged = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID("offline").build(), raised);
        forged.sign(new ECDSASigner(attacker));
        assertThat(redeem(shop, forged.serialize(), "5000.00").getStatus()).isEqualTo(400);
        assertThat(redeem(shop, "not.a.token", "1.00").getStatus()).isEqualTo(400);
    }

    @Test
    void tokenExpiredLongAgoCannotBeRedeemed() throws Exception {
        User shop = user("5555555555554444");
        JWTClaimsSet old = new JWTClaimsSet.Builder().issuer("finshield-offline").subject("x").jwtID("ot_old")
                .expirationTime(new Date(System.currentTimeMillis() - 73L * 3600 * 1000))
                .claim("typ", "offline-payment").claim("lim", "10.00").build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID("offline").build(), old);
        jwt.sign(new ECDSASigner(keys.offlinePrivateKey()));
        MockHttpServletResponse res = redeem(shop, jwt.serialize(), "1.00");
        assertThat(res.getStatus()).isEqualTo(400);
        assertThat(body(res).get("error").asText()).contains("expired");
    }

    @Test
    void issueRules() throws Exception {
        User alice = user("4242424242424242"), bob = user("5555555555554444");
        assertThat(issueRaw(alice, Map.of("amountLimit", 100, "ttlMinutes", 24 * 60 + 1, "cardId", alice.cardId)).getStatus()).isEqualTo(400);
        assertThat(issueRaw(alice, Map.of("amountLimit", 0, "ttlMinutes", 60, "cardId", alice.cardId)).getStatus()).isEqualTo(400);
        assertThat(issueRaw(alice, Map.of("amountLimit", 60000, "ttlMinutes", 60, "cardId", alice.cardId)).getStatus()).isEqualTo(400);
        assertThat(issueRaw(alice, Map.of("amountLimit", 10, "ttlMinutes", 60, "cardId", bob.cardId)).getStatus()).isEqualTo(404);
        assertThat(issueRaw(alice, Map.of("amountLimit", 10, "ttlMinutes", 60, "cardId", alice.cardId, "currency", "XYZ")).getStatus()).isEqualTo(400);
    }

    // ------------------------------------------------------------ helpers

    private JsonNode issue(User u, String limit, int ttl) throws Exception {
        MockHttpServletResponse res = issueRaw(u, Map.of("amountLimit", limit, "currency", "INR", "ttlMinutes", ttl, "cardId", u.cardId));
        assertThat(res.getStatus()).as(res.getContentAsString()).isEqualTo(201);
        return body(res);
    }

    private MockHttpServletResponse issueRaw(User u, Map<String, Object> body) throws Exception {
        return call(post("/api/offline/tokens"), body, u.token);
    }

    private MockHttpServletResponse redeem(User merchant, String token, String amount) throws Exception {
        return call(post("/api/offline/redeem"), Map.of("token", token, "amount", amount, "merchant", "Chai Point"), merchant.token);
    }

    private User user(String pan) throws Exception {
        String email = "offline-" + UUID.randomUUID() + "@example.com";
        String id = body(call(post("/api/auth/register"), Map.of("email", email, "password", PASSWORD), null)).get("id").asText();
        String token = body(call(post("/api/auth/login"), Map.of("email", email, "password", PASSWORD, "deviceName", "T"), null))
                .get("accessToken").asText();
        JsonNode card = json.valueToTree(Map.of("pan", pan, "holder", "Test User", "expMonth", 12,
                "expYear", YearMonth.now().getYear() + 2, "cvv", "123"));
        String cardId = (String) cards.add(id, card, "127.0.0.1").get("id");
        return new User(id, email, token, cardId);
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
