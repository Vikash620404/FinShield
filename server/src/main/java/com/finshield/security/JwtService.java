package com.finshield.security;

import com.finshield.config.AppProperties;
import com.finshield.crypto.ServerKeys;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.text.ParseException;
import java.time.Instant;
import java.util.Date;
import java.util.Optional;
import java.util.UUID;
import org.springframework.stereotype.Service;

/** Issues and verifies RS256 access tokens. */
@Service
public class JwtService {

    /** The ONLY algorithm accepted. Fixed in code, never read from the token header. */
    private static final JWSAlgorithm ALLOWED = JWSAlgorithm.RS256;

    private final ServerKeys keys;
    private final AppProperties.Jwt cfg;
    private final Denylist denylist;

    public JwtService(ServerKeys keys, AppProperties props, Denylist denylist) {
        this.keys = keys;
        this.cfg = props.getJwt();
        this.denylist = denylist;
    }

    public String issueAccessToken(String userId, String email) {
        Instant now = Instant.now();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(userId)
                .claim("email", email)
                .claim("scope", "user")
                .issuer(cfg.getIssuer())
                .audience(cfg.getAudience())
                .jwtID(UUID.randomUUID().toString())
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(cfg.getAccessTtl())))
                .build();
        JWSHeader header = new JWSHeader.Builder(ALLOWED).type(JOSEObjectType.JWT).keyID("jwt").build();
        SignedJWT jwt = new SignedJWT(header, claims);
        try {
            jwt.sign(new RSASSASigner(keys.jwtPrivateKey()));
        } catch (JOSEException e) {
            throw new IllegalStateException("Could not sign access token", e);
        }
        return jwt.serialize();
    }

    public long accessTtlSeconds() {
        return cfg.getAccessTtl().toSeconds();
    }

    /**
     * Returns the caller only if every check passes. Order: algorithm, signature, iss, aud, exp
     * (30 s clock skew), iat, then the deny list. Any failure gives empty: callers answer a generic 401.
     *
     * Blocks: "alg: none" (unsigned; SignedJWT.parse refuses it and the alg check would too),
     * RS256 -> HS256 confusion (alg check), payload tampering (signature), expired and logged-out tokens.
     */
    public Optional<AuthUser> verify(String token) {
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            if (!ALLOWED.equals(jwt.getHeader().getAlgorithm())) {
                return Optional.empty();
            }
            if (!jwt.verify(new RSASSAVerifier(keys.jwtPublicKey()))) {
                return Optional.empty();
            }
            JWTClaimsSet c = jwt.getJWTClaimsSet();
            Instant now = Instant.now();
            if (!cfg.getIssuer().equals(c.getIssuer())) {
                return Optional.empty();
            }
            if (c.getAudience() == null || !c.getAudience().contains(cfg.getAudience())) {
                return Optional.empty();
            }
            Date exp = c.getExpirationTime();
            if (exp == null || now.isAfter(exp.toInstant().plus(cfg.getClockSkew()))) {
                return Optional.empty();
            }
            Date iat = c.getIssueTime();
            if (iat != null && iat.toInstant().isAfter(now.plus(cfg.getClockSkew()))) {
                return Optional.empty();
            }
            if (c.getSubject() == null || c.getJWTID() == null) {
                return Optional.empty();
            }
            if (denylist.contains(c.getJWTID())) {
                return Optional.empty();
            }
            return Optional.of(new AuthUser(c.getSubject(), c.getStringClaim("email"), c.getJWTID(), exp.toInstant()));
        } catch (ParseException | JOSEException | RuntimeException e) {
            return Optional.empty();
        }
    }
}
