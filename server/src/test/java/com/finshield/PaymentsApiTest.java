package com.finshield;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.finshield.crypto.Random;
import com.finshield.payments.PaymentService;
import com.finshield.support.TestDatabase;
import com.nimbusds.jose.jwk.RSAKey;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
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

/** Phase 4: end-to-end encrypted P2P payment requests. The test plays both phones. */
@SpringBootTest
@AutoConfigureMockMvc
class PaymentsApiTest {

    private static final String PASSWORD = "CorrectHorse42battery";
    private static final String SECRET_NOTE = "Dinner at Bombay Canteen, my share";

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws Exception {
        Path tmp = Files.createTempDirectory("finshield-p2p-test");
        TestDatabase.register(r);
        r.add("finshield.keys-dir", () -> tmp.resolve("keys").toString());
        r.add("finshield.cert-dir", () -> tmp.resolve("certs").toString());
        r.add("finshield.security.login-rate-limit", () -> "1000");
    }

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired JdbcTemplate jdbc;

    /** One phone: an account, an access token and a device key pair. */
    private record Phone(String email, String token, KeyPair keys) {}

    @Test
    void validSignedRequestIsRelayedAndOnlyThePhonesCanReadIt() throws Exception {
        Phone alice = phone(), bob = phone();
        Map<String, Object> body = request(alice, bob, "1250.00");
        MockHttpServletResponse res = call(post("/api/payments/requests"), body, alice.token);
        assertThat(res.getStatus()).as(res.getContentAsString()).isEqualTo(201);
        JsonNode sent = body(res);
        assertThat(sent.get("status").asText()).isEqualTo("pending");
        assertThat(sent.get("from").asText()).isEqualTo(alice.email);

        // Bob sees it in his inbox, still encrypted; his key opens it.
        JsonNode inbox = body(call(get("/api/payments/inbox"), null, bob.token));
        assertThat(inbox).hasSize(1);
        JsonNode item = inbox.get(0);
        assertThat(item.toString()).doesNotContain(SECRET_NOTE).doesNotContain("1250");
        assertThat(open(bob.keys, item.get("envelope"), "kTo")).contains(SECRET_NOTE).contains("1250.00");
        // Alice can read her own copy from "sent".
        JsonNode sentList = body(call(get("/api/payments/sent"), null, alice.token));
        assertThat(open(alice.keys, sentList.get(0).get("envelope"), "kFrom")).contains(SECRET_NOTE);
        // The fingerprint Bob sees is the one Alice registered.
        assertThat(item.get("fromThumbprint").asText()).isEqualTo(thumbprint(alice.keys));
    }

    @Test
    void serverStoresNothingReadable() throws Exception {
        Phone alice = phone(), bob = phone();
        assertThat(call(post("/api/payments/requests"), request(alice, bob, "99.00"), alice.token).getStatus()).isEqualTo(201);
        String row = jdbc.queryForMap("SELECT * FROM payment_requests WHERE from_user = (SELECT id FROM users WHERE email = ?)",
                alice.email).toString();
        assertThat(row).doesNotContain(SECRET_NOTE).doesNotContain("99.00");
        String audit = jdbc.queryForList("SELECT COALESCE(detail::text, '') FROM audit WHERE event = 'payment_request_sent'",
                String.class).toString();
        assertThat(audit).doesNotContain(SECRET_NOTE).doesNotContain("99.00");
    }

    @Test
    void changedCiphertextIsRejected() throws Exception {
        Phone alice = phone(), bob = phone();
        Map<String, Object> body = request(alice, bob, "10.00");
        @SuppressWarnings("unchecked")
        Map<String, Object> env = (Map<String, Object>) body.get("envelope");
        byte[] ct = Base64.getDecoder().decode((String) env.get("ct"));
        ct[0] ^= 1;
        env.put("ct", Base64.getEncoder().encodeToString(ct));
        MockHttpServletResponse res = call(post("/api/payments/requests"), body, alice.token);
        assertThat(res.getStatus()).isEqualTo(400);
        assertThat(body(res).get("error").asText()).isEqualTo("Invalid signature");
    }

    @Test
    void requestSignedByAnotherKeyIsRejected() throws Exception {
        Phone alice = phone(), bob = phone();
        // Mallory stole Alice's access token but not her device private key.
        KeyPair mallory = rsa();
        Map<String, Object> body = request(new Phone(alice.email, alice.token, mallory), bob, "500.00");
        assertThat(call(post("/api/payments/requests"), body, alice.token).getStatus()).isEqualTo(400);
    }

    @Test
    void onlyTheReceiverAnswersAndOnlyOnce() throws Exception {
        Phone alice = phone(), bob = phone(), eve = phone();
        String id = body(call(post("/api/payments/requests"), request(alice, bob, "20.00"), alice.token)).get("id").asText();
        String path = "/api/payments/requests/" + id;
        assertThat(call(patch(path), Map.of("status", "paid"), alice.token).getStatus()).isEqualTo(404); // sender
        assertThat(call(patch(path), Map.of("status", "paid"), eve.token).getStatus()).isEqualTo(404);   // stranger
        assertThat(call(patch(path), Map.of("status", "maybe"), bob.token).getStatus()).isEqualTo(400);
        MockHttpServletResponse ok = call(patch(path), Map.of("status", "paid"), bob.token);
        assertThat(ok.getStatus()).isEqualTo(200);
        assertThat(body(ok).get("status").asText()).isEqualTo("paid");
        assertThat(call(patch(path), Map.of("status", "declined"), bob.token).getStatus()).isEqualTo(409);
        assertThat(body(call(get("/api/payments/inbox"), null, eve.token))).isEmpty();
    }

    @Test
    void publicKeyRulesAndLookup() throws Exception {
        Phone alice = phone();
        KeyPair kp = rsa();
        // Private parts are refused.
        Map<String, Object> priv = new RSAKey.Builder((RSAPublicKey) kp.getPublic())
                .privateKey(kp.getPrivate()).build().toJSONObject();
        assertThat(call(put("/api/users/me/public-key"), Map.of("jwk", priv), alice.token).getStatus()).isEqualTo(400);
        // Small keys are refused.
        KeyPairGenerator small = KeyPairGenerator.getInstance("RSA");
        small.initialize(1024);
        Map<String, Object> weak = new RSAKey.Builder((RSAPublicKey) small.generateKeyPair().getPublic()).build().toJSONObject();
        assertThat(call(put("/api/users/me/public-key"), Map.of("jwk", weak), alice.token).getStatus()).isEqualTo(400);
        // Lookup gives the registered key and thumbprint; unknown email gives 404.
        JsonNode found = body(call(get("/api/users/public-key?email=" + alice.email.toUpperCase()), null, alice.token));
        assertThat(found.get("thumbprint").asText()).isEqualTo(thumbprint(alice.keys));
        assertThat(found.get("jwk").has("d")).isFalse();
        assertThat(call(get("/api/users/public-key?email=nobody@example.com"), null, alice.token).getStatus()).isEqualTo(404);
    }

    @Test
    void cannotRequestFromYourselfOrSomeoneWithoutAKey() throws Exception {
        Phone alice = phone();
        assertThat(call(post("/api/payments/requests"), request(alice, alice, "1.00"), alice.token).getStatus()).isEqualTo(400);
        String noKeyEmail = "nokey-" + UUID.randomUUID() + "@example.com";
        assertThat(call(post("/api/auth/register"), Map.of("email", noKeyEmail, "password", PASSWORD), null).getStatus()).isEqualTo(201);
        Phone ghost = new Phone(noKeyEmail, null, rsa());
        assertThat(call(post("/api/payments/requests"), request(alice, ghost, "1.00"), alice.token).getStatus()).isEqualTo(404);
    }

    // ------------------------------------------------------------ the "app" side

    /** What the sender's phone does: AES-GCM content, key wrapped for both phones, signature over it all. */
    private Map<String, Object> request(Phone from, Phone to, String amount) throws Exception {
        byte[] key = Random.bytes(32);
        byte[] iv = Random.bytes(12);
        byte[] plain = json.writeValueAsBytes(Map.of("amount", amount, "currency", "INR", "note", SECRET_NOTE,
                "from", from.email, "to", to.email, "ts", System.currentTimeMillis()));
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        byte[] ct = aes.doFinal(plain);
        Base64.Encoder b64 = Base64.getEncoder();
        String ivB = b64.encodeToString(iv), ctB = b64.encodeToString(ct);
        String kTo = b64.encodeToString(wrap((RSAPublicKey) to.keys.getPublic(), key));
        String kFrom = b64.encodeToString(wrap((RSAPublicKey) from.keys.getPublic(), key));
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(from.keys.getPrivate());
        s.update(PaymentService.signingInput(to.email, ivB, ctB, kTo, kFrom).getBytes(StandardCharsets.UTF_8));
        Map<String, Object> env = new HashMap<>(Map.of("iv", ivB, "ct", ctB, "kTo", kTo, "kFrom", kFrom));
        return new HashMap<>(Map.of("toEmail", to.email, "envelope", env, "signature", b64.encodeToString(s.sign())));
    }

    private String open(KeyPair me, JsonNode env, String which) throws Exception {
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding");
        rsa.init(Cipher.DECRYPT_MODE, me.getPrivate());
        byte[] key = rsa.doFinal(Base64.getDecoder().decode(env.get(which).asText()));
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(128, Base64.getDecoder().decode(env.get("iv").asText())));
        return new String(aes.doFinal(Base64.getDecoder().decode(env.get("ct").asText())), StandardCharsets.UTF_8);
    }

    private static byte[] wrap(RSAPublicKey key, byte[] aesKey) throws Exception {
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding");
        rsa.init(Cipher.ENCRYPT_MODE, key);
        return rsa.doFinal(aesKey);
    }

    private Phone phone() throws Exception {
        String email = "p2p-" + UUID.randomUUID() + "@example.com";
        assertThat(call(post("/api/auth/register"), Map.of("email", email, "password", PASSWORD), null).getStatus()).isEqualTo(201);
        String token = body(call(post("/api/auth/login"), Map.of("email", email, "password", PASSWORD, "deviceName", "Phone"), null))
                .get("accessToken").asText();
        KeyPair kp = rsa();
        Map<String, Object> jwk = new RSAKey.Builder((RSAPublicKey) kp.getPublic()).build().toJSONObject();
        MockHttpServletResponse reg = call(put("/api/users/me/public-key"), Map.of("jwk", jwk), token);
        assertThat(reg.getStatus()).as(reg.getContentAsString()).isEqualTo(200);
        return new Phone(email, token, kp);
    }

    private static KeyPair rsa() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        return g.generateKeyPair();
    }

    private static String thumbprint(KeyPair kp) throws Exception {
        return new RSAKey.Builder((RSAPublicKey) kp.getPublic()).build().computeThumbprint("SHA-256").toString();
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
