package com.finshield.crypto;

import com.finshield.config.AppProperties;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Server key pairs, generated on first start and kept in keys/ (never commit that folder).
 * Each key has ONE purpose and is never reused for another. In production these live in a KMS / HSM.
 *
 *   jwt        RSA-2048    signs access tokens (RS256)
 *   transport  RSA-2048    unwraps AES keys sent by the app (RSA-OAEP), from Phase 2
 *   offline    EC P-256    signs offline payment tokens (ES256), from Phase 5
 */
@Component
public class ServerKeys {

    private static final Logger log = LoggerFactory.getLogger(ServerKeys.class);

    private final Path dir;
    private final KeyPair jwt;
    private final KeyPair transport;
    private final KeyPair offline;
    private final Map<String, Object> publicJwks;

    public ServerKeys(AppProperties props) throws GeneralSecurityException, IOException {
        this.dir = Path.of(props.getKeysDir()).toAbsolutePath();
        Files.createDirectories(dir);
        this.jwt = loadOrCreate("jwt", "RSA");
        this.transport = loadOrCreate("transport", "RSA");
        this.offline = loadOrCreate("offline", "EC");

        Map<String, Object> jwks = new LinkedHashMap<>();
        jwks.put("transport", new RSAKey.Builder((RSAPublicKey) transport.getPublic())
                .keyID("transport").keyUse(KeyUse.ENCRYPTION).algorithm(JWEAlgorithm.RSA_OAEP)
                .build().toJSONObject());
        jwks.put("jwt", new RSAKey.Builder((RSAPublicKey) jwt.getPublic())
                .keyID("jwt").keyUse(KeyUse.SIGNATURE).algorithm(JWSAlgorithm.RS256)
                .build().toJSONObject());
        jwks.put("offline", new ECKey.Builder(Curve.P_256, (ECPublicKey) offline.getPublic())
                .keyID("offline").keyUse(KeyUse.SIGNATURE).algorithm(JWSAlgorithm.ES256)
                .build().toJSONObject());
        this.publicJwks = Collections.unmodifiableMap(jwks);
    }

    private KeyPair loadOrCreate(String name, String algorithm) throws GeneralSecurityException, IOException {
        Path privFile = dir.resolve(name + ".private.pem");
        Path pubFile = dir.resolve(name + ".public.pem");
        if (!Files.exists(privFile)) {
            KeyPairGenerator gen = KeyPairGenerator.getInstance(algorithm);
            if ("RSA".equals(algorithm)) {
                gen.initialize(2048);
            } else {
                gen.initialize(new ECGenParameterSpec("secp256r1"));
            }
            KeyPair kp = gen.generateKeyPair();
            SecretFiles.writeSecretPem(privFile, "PRIVATE KEY", kp.getPrivate().getEncoded()); // PKCS#8
            SecretFiles.writePem(pubFile, "PUBLIC KEY", kp.getPublic().getEncoded());           // SPKI
            log.info("Generated the '{}' key pair in {}", name, dir);
        }
        KeyFactory kf = KeyFactory.getInstance(algorithm);
        return new KeyPair(
                kf.generatePublic(new X509EncodedKeySpec(SecretFiles.readPem(pubFile))),
                kf.generatePrivate(new PKCS8EncodedKeySpec(SecretFiles.readPem(privFile))));
    }

    public RSAPrivateKey jwtPrivateKey() { return (RSAPrivateKey) jwt.getPrivate(); }
    public RSAPublicKey jwtPublicKey() { return (RSAPublicKey) jwt.getPublic(); }
    public RSAPrivateKey transportPrivateKey() { return (RSAPrivateKey) transport.getPrivate(); }
    public ECPrivateKey offlinePrivateKey() { return (ECPrivateKey) offline.getPrivate(); }
    public ECPublicKey offlinePublicKey() { return (ECPublicKey) offline.getPublic(); }
    public Path keysDir() { return dir; }

    /** Public keys only, as JWKs. Safe to publish. */
    public Map<String, Object> publicJwks() { return publicJwks; }
}
