package com.finshield;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.finshield.crypto.ServerKeys;
import com.finshield.support.TestDatabase;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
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

/**
 * Phase 1 security tests. Each control is proven by an attack that it blocks,
 * not only by the happy path.
 */
@SpringBootTest
@AutoConfigureMockMvc
class AuthApiTest {

    private static final Path TMP = tempDir();
    private static final String PASSWORD = "CorrectHorse42battery";

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        TestDatabase.register(r);
        r.add("finshield.keys-dir", () -> TMP.resolve("keys").toString());
        r.add("finshield.cert-dir", () -> TMP.resolve("certs").toString());
        r.add("finshield.security.login-rate-limit", () -> "1000"); // the limiter has its own test
    }

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired ServerKeys keys;
    @Autowired JdbcTemplate jdbc;

    // ------------------------------------------------------------ registration

    @Test
    void weakPasswordsAreRejected() throws Exception {
        assertThat(call(post("/api/auth/register"), Map.of("email", email(), "password", "short1"), null).getStatus()).isEqualTo(400);
        assertThat(call(post("/api/auth/register"), Map.of("email", email(), "password", "onlylettershere"), null).getStatus()).isEqualTo(400);
        assertThat(call(post("/api/auth/register"), Map.of("email", email(), "password", "123456789012345"), null).getStatus()).isEqualTo(400);
    }

    @Test
    void duplicateEmailIsRejected() throws Exception {
        String email = email();
        register(email);
        MockHttpServletResponse again = call(post("/api/auth/register"), Map.of("email", email.toUpperCase(), "password", PASSWORD), null);
        assertThat(again.getStatus()).isEqualTo(409);
    }

    @Test
    void passwordIsStoredOnlyAsScryptHash() throws Exception {
        String email = email();
        register(email);
        Map<String, Object> row = jdbc.queryForMap("SELECT pw_hash, pw_salt FROM users WHERE email = ?", email);
        assertThat(row.toString()).doesNotContain(PASSWORD);
        assertThat(java.util.Base64.getDecoder().decode((String) row.get("pw_hash"))).hasSize(64);
        assertThat(java.util.Base64.getDecoder().decode((String) row.get("pw_salt"))).hasSize(16);
    }

    // ------------------------------------------------------------ login and lockout

    @Test
    void loginReturnsShortLivedAccessTokenAndRefreshToken() throws Exception {
        String email = email();
        register(email);
        JsonNode tokens = login(email);
        assertThat(tokens.get("accessToken").asText().split("\\.")).hasSize(3);
        assertThat(tokens.get("refreshToken").asText()).hasSizeGreaterThanOrEqualTo(43);
        assertThat(tokens.get("expiresIn").asLong()).isEqualTo(900);

        String hash = jdbc.queryForObject("SELECT token_hash FROM refresh_tokens WHERE user_id = (SELECT id FROM users WHERE email = ?)", String.class, email);
        assertThat(hash).isNotEqualTo(tokens.get("refreshToken").asText()).hasSize(64);
    }

    @Test
    void wrongPasswordAndUnknownEmailGiveTheSameGeneric401() throws Exception {
        String email = email();
        register(email);
        MockHttpServletResponse wrong = call(post("/api/auth/login"), Map.of("email", email, "password", "WrongPassword99"), null);
        MockHttpServletResponse unknown = call(post("/api/auth/login"), Map.of("email", email(), "password", PASSWORD), null);
        assertThat(wrong.getStatus()).isEqualTo(401);
        assertThat(unknown.getStatus()).isEqualTo(401);
        assertThat(wrong.getContentAsString()).isEqualTo(unknown.getContentAsString());
    }

    @Test
    void sixFailedLoginsLockTheAccount() throws Exception {
        String email = email();
        register(email);
        for (int i = 1; i <= 5; i++) {
            assertThat(call(post("/api/auth/login"), Map.of("email", email, "password", "WrongPassword99"), null).getStatus()).isEqualTo(401);
        }
        assertThat(call(post("/api/auth/login"), Map.of("email", email, "password", "WrongPassword99"), null).getStatus()).isEqualTo(423);
        // Even the right password is refused while locked.
        assertThat(call(post("/api/auth/login"), Map.of("email", email, "password", PASSWORD), null).getStatus()).isEqualTo(423);
    }

    // ------------------------------------------------------------ JWT verification

    @Test
    void validAccessTokenIsAccepted() throws Exception {
        String email = email();
        register(email);
        String access = login(email).get("accessToken").asText();
        MockHttpServletResponse me = call(get("/api/auth/me"), null, access);
        assertThat(me.getStatus()).isEqualTo(200);
        assertThat(body(me).get("email").asText()).isEqualTo(email);
    }

    @Test
    void missingTokenIsRejected() throws Exception {
        MockHttpServletResponse res = call(get("/api/auth/me"), null, null);
        assertThat(res.getStatus()).isEqualTo(401);
        assertThat(body(res).get("error").asText()).isEqualTo("Invalid or missing access token");
    }

    @Test
    void algNoneTokenIsRejected() throws Exception {
        String userId = register(email());
        String header = Base64URL.encode("{\"alg\":\"none\",\"typ\":\"JWT\"}").toString();
        String payload = Base64URL.encode(claims(userId, Instant.now().plusSeconds(600)).toString()).toString();
        assertThat(call(get("/api/auth/me"), null, header + "." + payload + ".").getStatus()).isEqualTo(401);
    }

    @Test
    void hs256TokenSignedWithThePublicKeyIsRejected() throws Exception {
        String userId = register(email());
        // Algorithm confusion: an attacker uses the PUBLIC key as an HMAC secret.
        byte[] publicPem = Files.readAllBytes(keys.keysDir().resolve("jwt.public.pem"));
        SignedJWT forged = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build(),
                claims(userId, Instant.now().plusSeconds(600)));
        forged.sign(new MACSigner(publicPem));
        assertThat(call(get("/api/auth/me"), null, forged.serialize()).getStatus()).isEqualTo(401);
    }

    @Test
    void expiredTokenIsRejectedButAFreshOneWithTheSameKeyWorks() throws Exception {
        String userId = register(email());
        String fresh = signWithServerKey(claims(userId, Instant.now().plusSeconds(600)));
        String expired = signWithServerKey(claims(userId, Instant.now().minusSeconds(120))); // past the 30 s skew
        assertThat(call(get("/api/auth/me"), null, fresh).getStatus()).isEqualTo(200);
        assertThat(call(get("/api/auth/me"), null, expired).getStatus()).isEqualTo(401);
    }

    @Test
    void tamperedPayloadIsRejected() throws Exception {
        String victimId = register(email());
        String attackerEmail = email();
        register(attackerEmail);
        String[] parts = login(attackerEmail).get("accessToken").asText().split("\\.");
        String evilPayload = Base64URL.encode(claims(victimId, Instant.now().plusSeconds(600)).toString()).toString();
        assertThat(call(get("/api/auth/me"), null, parts[0] + "." + evilPayload + "." + parts[2]).getStatus()).isEqualTo(401);
    }

    @Test
    void wrongIssuerIsRejected() throws Exception {
        String userId = register(email());
        JWTClaimsSet c = new JWTClaimsSet.Builder(claims(userId, Instant.now().plusSeconds(600))).issuer("evil-issuer").build();
        assertThat(call(get("/api/auth/me"), null, signWithServerKey(c)).getStatus()).isEqualTo(401);
    }

    @Test
    void loggedOutAccessTokenAndRefreshTokenStopWorking() throws Exception {
        String email = email();
        register(email);
        JsonNode tokens = login(email);
        String access = tokens.get("accessToken").asText();
        String refresh = tokens.get("refreshToken").asText();

        assertThat(call(post("/api/auth/logout"), Map.of("refreshToken", refresh), access).getStatus()).isEqualTo(204);
        assertThat(call(get("/api/auth/me"), null, access).getStatus()).isEqualTo(401);
        assertThat(call(post("/api/auth/refresh"), Map.of("refreshToken", refresh), null).getStatus()).isEqualTo(401);
    }

    // ------------------------------------------------------------ refresh rotation

    @Test
    void refreshRotatesToANewPair() throws Exception {
        String email = email();
        register(email);
        JsonNode first = login(email);
        MockHttpServletResponse res = call(post("/api/auth/refresh"), Map.of("refreshToken", first.get("refreshToken").asText()), null);
        assertThat(res.getStatus()).isEqualTo(200);
        JsonNode second = body(res);
        assertThat(second.get("refreshToken").asText()).isNotEqualTo(first.get("refreshToken").asText());
        assertThat(second.get("accessToken").asText()).isNotEqualTo(first.get("accessToken").asText());
        assertThat(call(get("/api/auth/me"), null, second.get("accessToken").asText()).getStatus()).isEqualTo(200);
    }

    @Test
    void reusingAnOldRefreshTokenRevokesTheWholeFamily() throws Exception {
        String email = email();
        register(email);
        JsonNode tokens = login(email);
        String r1 = tokens.get("refreshToken").asText();
        String r2 = body(call(post("/api/auth/refresh"), Map.of("refreshToken", r1), null)).get("refreshToken").asText();

        // The attacker replays the stolen, already-used r1.
        assertThat(call(post("/api/auth/refresh"), Map.of("refreshToken", r1), null).getStatus()).isEqualTo(401);
        // The victim's current token r2 is now dead too: both must log in again.
        assertThat(call(post("/api/auth/refresh"), Map.of("refreshToken", r2), null).getStatus()).isEqualTo(401);

        JsonNode audit = body(call(get("/api/audit"), null, tokens.get("accessToken").asText()));
        assertThat(audit.toString()).contains("refresh_token_reuse");
    }

    @Test
    void logoutAllRevokesEverySession() throws Exception {
        String email = email();
        register(email);
        JsonNode phone = login(email, "Phone");
        JsonNode tablet = login(email, "Tablet");

        JsonNode sessions = body(call(get("/api/auth/sessions"), null, phone.get("accessToken").asText()));
        assertThat(sessions).hasSize(2);

        assertThat(call(post("/api/auth/logout-all"), null, phone.get("accessToken").asText()).getStatus()).isEqualTo(204);
        assertThat(call(post("/api/auth/refresh"), Map.of("refreshToken", phone.get("refreshToken").asText()), null).getStatus()).isEqualTo(401);
        assertThat(call(post("/api/auth/refresh"), Map.of("refreshToken", tablet.get("refreshToken").asText()), null).getStatus()).isEqualTo(401);
    }

    // ------------------------------------------------------------ public endpoints and headers

    @Test
    void keysEndpointPublishesPublicKeysOnly() throws Exception {
        JsonNode jwks = body(call(get("/api/keys"), null, null));
        assertThat(jwks.get("jwt").get("kty").asText()).isEqualTo("RSA");
        assertThat(jwks.get("transport").get("kty").asText()).isEqualTo("RSA");
        assertThat(jwks.get("offline").get("crv").asText()).isEqualTo("P-256");
        assertThat(jwks.get("jwt").has("d")).isFalse();
        assertThat(jwks.get("transport").has("d")).isFalse();
        assertThat(jwks.get("offline").has("d")).isFalse();
    }

    @Test
    void responsesCarrySecurityHeaders() throws Exception {
        MockHttpServletResponse res = call(get("/health"), null, null);
        assertThat(res.getStatus()).isEqualTo(200);
        assertThat(res.getHeader("Cache-Control")).contains("no-store");
        assertThat(res.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
        assertThat(res.getHeader("X-Frame-Options")).isEqualTo("DENY");
        assertThat(res.getHeader("Content-Security-Policy")).contains("default-src 'none'");
    }

    @Test
    void corsAllowsLocalDevOriginsOnly() throws Exception {
        MockHttpServletResponse local = mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                .options("/api/auth/login").header("Origin", "http://localhost:5173")
                .header("Access-Control-Request-Method", "POST")).andReturn().getResponse();
        assertThat(local.getHeader("Access-Control-Allow-Origin")).isEqualTo("http://localhost:5173");

        MockHttpServletResponse evil = mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                .options("/api/auth/login").header("Origin", "https://evil.example")
                .header("Access-Control-Request-Method", "POST")).andReturn().getResponse();
        assertThat(evil.getHeader("Access-Control-Allow-Origin")).isNull();
    }

    @Test
    void malformedJsonGivesA400WithoutDetails() throws Exception {
        MockHttpServletResponse res = mvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON).content("{not json")).andReturn().getResponse();
        assertThat(res.getStatus()).isEqualTo(400);
        assertThat(res.getContentAsString()).doesNotContain("Exception");
    }

    // ------------------------------------------------------------ helpers

    private static Path tempDir() {
        try {
            return Files.createTempDirectory("finshield-test");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static String email() {
        return "user-" + UUID.randomUUID() + "@example.com";
    }

    /** Registers a user and returns its id. */
    private String register(String email) throws Exception {
        MockHttpServletResponse res = call(post("/api/auth/register"), Map.of("email", email, "password", PASSWORD), null);
        assertThat(res.getStatus()).isEqualTo(201);
        return body(res).get("id").asText();
    }

    private JsonNode login(String email) throws Exception {
        return login(email, "Test device");
    }

    private JsonNode login(String email, String device) throws Exception {
        MockHttpServletResponse res = call(post("/api/auth/login"),
                Map.of("email", email, "password", PASSWORD, "deviceName", device), null);
        assertThat(res.getStatus()).isEqualTo(200);
        return body(res);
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

    private static JWTClaimsSet claims(String userId, Instant exp) {
        return new JWTClaimsSet.Builder()
                .subject(userId)
                .claim("email", "someone@example.com")
                .issuer("finshield-auth")
                .audience("finshield-app")
                .jwtID(UUID.randomUUID().toString())
                .issueTime(Date.from(exp.minusSeconds(900)))
                .expirationTime(Date.from(exp))
                .build();
    }

    private String signWithServerKey(JWTClaimsSet claims) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).type(JOSEObjectType.JWT).keyID("jwt").build(), claims);
        jwt.sign(new RSASSASigner(keys.jwtPrivateKey()));
        return jwt.serialize();
    }
}
