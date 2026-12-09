package com.finshield.auth;

import com.finshield.audit.AuditService;
import com.finshield.config.AppProperties;
import com.finshield.crypto.Passwords;
import com.finshield.crypto.Random;
import com.finshield.error.ApiException;
import com.finshield.security.AuthUser;
import com.finshield.security.Denylist;
import com.finshield.security.JwtService;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Module 1: registration, login with lockout, refresh-token rotation with reuse detection,
 * logout, and sessions. Errors are deliberately generic so they reveal as little as possible.
 */
@Service
public class AuthService {

    public record TokenPair(String accessToken, String refreshToken, long expiresIn, String tokenType) {}

    private record UserRow(String id, String email, Passwords.Hash password, int failed, Long lockedUntil,
                           long createdAt) {}

    private record RefreshRow(String id, String userId, String familyId, String device, long expiresAt,
                              boolean revoked, String replacedBy) {}

    private static final Pattern EMAIL = Pattern.compile("^[^\\s@]{1,64}@[^\\s@]{1,185}\\.[^\\s@]{2,63}$");
    private static final String BAD_LOGIN = "Invalid email or password";
    private static final String BAD_REFRESH = "Invalid refresh token";

    /** Hash checked for unknown emails, so a miss takes as long as a wrong password (no user enumeration by timing). */
    private static final Passwords.Hash DUMMY_HASH = Passwords.hash("timing-equaliser-0000");

    private final JdbcTemplate jdbc;
    private final JwtService jwt;
    private final Denylist denylist;
    private final AuditService audit;
    private final AppProperties props;

    public AuthService(JdbcTemplate jdbc, JwtService jwt, Denylist denylist, AuditService audit, AppProperties props) {
        this.jdbc = jdbc;
        this.jwt = jwt;
        this.denylist = denylist;
        this.audit = audit;
        this.props = props;
    }

    // ---------------------------------------------------------------- register

    public Map<String, Object> register(String rawEmail, String password, String ip) {
        String email = normaliseEmail(rawEmail);
        if (email == null) {
            throw ApiException.badRequest("A valid email is required");
        }
        String problem = Passwords.policyViolation(password, props.getSecurity().getMinPasswordLength());
        if (problem != null) {
            throw ApiException.badRequest(problem);
        }
        if (findUserByEmail(email).isPresent()) {
            throw new ApiException(409, "Email already registered");
        }
        Passwords.Hash hash = Passwords.hash(password);
        String id = UUID.randomUUID().toString();
        long now = System.currentTimeMillis();
        try {
            jdbc.update("INSERT INTO users (id, email, pw_hash, pw_salt, failed, created_at) VALUES (?, ?, ?, ?, 0, ?)",
                    id, email, hash.hash(), hash.salt(), now);
        } catch (org.springframework.dao.DuplicateKeyException e) {
            throw new ApiException(409, "Email already registered");
        }
        audit.record(id, "register", ip);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", id);
        out.put("email", email);
        return out;
    }

    // ---------------------------------------------------------------- login

    /** Not @Transactional on purpose: the failed-attempt counter must be saved even when login fails. */
    public TokenPair login(String rawEmail, String password, String deviceName, String ip) {
        String email = normaliseEmail(rawEmail);
        if (email == null || password == null || password.isEmpty()) {
            throw ApiException.badRequest("Email and password are required");
        }
        Optional<UserRow> found = findUserByEmail(email);
        if (found.isEmpty()) {
            Passwords.verify(password, DUMMY_HASH);
            audit.record(null, "login_failed", ip, Map.of("reason", "unknown_email"));
            throw ApiException.unauthorized(BAD_LOGIN);
        }
        UserRow user = found.get();
        long now = System.currentTimeMillis();

        if (user.lockedUntil() != null && user.lockedUntil() > now) {
            audit.record(user.id(), "login_blocked_locked", ip);
            throw new ApiException(423, "Account locked. Try again later.");
        }

        if (!Passwords.verify(password, user.password())) {
            int failed = user.failed() + 1;
            AppProperties.Security sec = props.getSecurity();
            if (failed >= sec.getMaxFailedLogins()) {
                // PCI DSS 8.3.4: lock the account; the counter starts again after the lockout.
                jdbc.update("UPDATE users SET failed = 0, locked_until = ? WHERE id = ?",
                        now + sec.getLockout().toMillis(), user.id());
                audit.record(user.id(), "account_locked", ip, Map.of("failedAttempts", failed));
                throw new ApiException(423, "Account locked. Try again later.");
            }
            jdbc.update("UPDATE users SET failed = ? WHERE id = ?", failed, user.id());
            audit.record(user.id(), "login_failed", ip, Map.of("failedAttempts", failed));
            throw ApiException.unauthorized(BAD_LOGIN);
        }

        jdbc.update("UPDATE users SET failed = 0, locked_until = NULL WHERE id = ?", user.id());
        String device = cleanDevice(deviceName);
        TokenPair pair = issuePair(user.id(), user.email(), UUID.randomUUID().toString(), device);
        audit.record(user.id(), "login", ip, Map.of("device", device));
        return pair;
    }

    // ---------------------------------------------------------------- refresh

    /**
     * Rotation: each refresh token works ONCE. Presenting a used or revoked token is treated as
     * theft: the whole family (every token descended from that login) is revoked, so both the
     * attacker and the victim must log in again.
     */
    @Transactional(noRollbackFor = ApiException.class)
    public TokenPair refresh(String refreshToken, String ip) {
        if (refreshToken == null || refreshToken.isBlank()) {
            throw ApiException.badRequest("refreshToken is required");
        }
        RefreshRow row = findRefresh(Random.sha256Hex(refreshToken))
                .orElseThrow(() -> ApiException.unauthorized(BAD_REFRESH));

        if (row.revoked() || row.replacedBy() != null) {
            revokeFamilyAsTheft(row, ip);
        }
        if (row.expiresAt() <= System.currentTimeMillis()) {
            throw ApiException.unauthorized(BAD_REFRESH);
        }
        UserRow user = findUserById(row.userId()).orElseThrow(() -> ApiException.unauthorized(BAD_REFRESH));

        String newId = UUID.randomUUID().toString();
        // Conditional update: only one caller can ever consume this token.
        int consumed = jdbc.update(
                "UPDATE refresh_tokens SET replaced_by = ? WHERE id = ? AND replaced_by IS NULL AND revoked = 0",
                newId, row.id());
        if (consumed != 1) {
            revokeFamilyAsTheft(row, ip);
        }
        return issuePair(user.id(), user.email(), row.familyId(), row.device(), newId);
    }

    private void revokeFamilyAsTheft(RefreshRow row, String ip) {
        jdbc.update("UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?", row.familyId());
        audit.record(row.userId(), "refresh_token_reuse", ip, Map.of("device", String.valueOf(row.device())));
        throw ApiException.unauthorized(BAD_REFRESH);
    }

    // ---------------------------------------------------------------- logout

    /** Revokes the session (refresh-token family) and deny-lists the current access token. */
    public void logout(AuthUser user, String refreshToken, String ip) {
        if (refreshToken != null && !refreshToken.isBlank()) {
            jdbc.update("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ? AND family_id = "
                            + "(SELECT family_id FROM refresh_tokens WHERE token_hash = ? AND user_id = ?)",
                    user.id(), Random.sha256Hex(refreshToken), user.id());
        }
        denylist.add(user.jti(), user.expiresAt());
        audit.record(user.id(), "logout", ip);
    }

    /** "Log out all devices": revokes every refresh token of the user. */
    public void logoutAll(AuthUser user, String ip) {
        int sessions = jdbc.update(
                "UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ? AND revoked = 0 AND replaced_by IS NULL",
                user.id());
        denylist.add(user.jti(), user.expiresAt());
        audit.record(user.id(), "logout_all", ip, Map.of("sessions", sessions));
    }

    // ---------------------------------------------------------------- me, sessions

    public Map<String, Object> me(AuthUser caller) {
        UserRow user = findUserById(caller.id()).orElseThrow(() -> ApiException.unauthorized("Invalid or missing access token"));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", user.id());
        out.put("email", user.email());
        out.put("createdAt", user.createdAt());
        return out;
    }

    /** One row per active login (token family): device, when it started, last refresh, expiry. */
    public List<Map<String, Object>> sessions(AuthUser caller) {
        return jdbc.query("""
                SELECT t.family_id, t.device, t.created_at, t.expires_at,
                       (SELECT MIN(f.created_at) FROM refresh_tokens f WHERE f.family_id = t.family_id) AS started_at
                FROM refresh_tokens t
                WHERE t.user_id = ? AND t.revoked = 0 AND t.replaced_by IS NULL AND t.expires_at > ?
                ORDER BY t.created_at DESC
                """,
                (rs, i) -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("id", rs.getString("family_id"));
                    row.put("device", rs.getString("device"));
                    row.put("startedAt", rs.getLong("started_at"));
                    row.put("lastRefreshAt", rs.getLong("created_at"));
                    row.put("expiresAt", rs.getLong("expires_at"));
                    return row;
                },
                caller.id(), System.currentTimeMillis());
    }

    // ---------------------------------------------------------------- helpers

    private TokenPair issuePair(String userId, String email, String familyId, String device) {
        return issuePair(userId, email, familyId, device, UUID.randomUUID().toString());
    }

    private TokenPair issuePair(String userId, String email, String familyId, String device, String refreshId) {
        String refreshToken = Random.token();
        long now = System.currentTimeMillis();
        jdbc.update("""
                INSERT INTO refresh_tokens (id, user_id, token_hash, family_id, device, expires_at, revoked, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                """,
                refreshId, userId, Random.sha256Hex(refreshToken), familyId, device,
                now + props.getJwt().getRefreshTtl().toMillis(), now);
        return new TokenPair(jwt.issueAccessToken(userId, email), refreshToken, jwt.accessTtlSeconds(), "Bearer");
    }

    private Optional<UserRow> findUserByEmail(String email) {
        return jdbc.query("SELECT * FROM users WHERE email = ?", AuthService::mapUser, email).stream().findFirst();
    }

    private Optional<UserRow> findUserById(String id) {
        return jdbc.query("SELECT * FROM users WHERE id = ?", AuthService::mapUser, id).stream().findFirst();
    }

    private Optional<RefreshRow> findRefresh(String tokenHash) {
        return jdbc.query("SELECT * FROM refresh_tokens WHERE token_hash = ?",
                (rs, i) -> new RefreshRow(
                        rs.getString("id"), rs.getString("user_id"), rs.getString("family_id"),
                        rs.getString("device"), rs.getLong("expires_at"), rs.getInt("revoked") != 0,
                        rs.getString("replaced_by")),
                tokenHash).stream().findFirst();
    }

    private static UserRow mapUser(ResultSet rs, int i) throws SQLException {
        long lockedUntil = rs.getLong("locked_until");
        Long locked = rs.wasNull() ? null : lockedUntil;
        return new UserRow(rs.getString("id"), rs.getString("email"),
                new Passwords.Hash(rs.getString("pw_hash"), rs.getString("pw_salt")),
                rs.getInt("failed"), locked, rs.getLong("created_at"));
    }

    private static String normaliseEmail(String email) {
        if (email == null) {
            return null;
        }
        String e = email.trim().toLowerCase(Locale.ROOT);
        return EMAIL.matcher(e).matches() ? e : null;
    }

    private static String cleanDevice(String device) {
        if (device == null || device.isBlank()) {
            return "Unknown device";
        }
        String d = device.strip().replaceAll("\\p{Cntrl}", "");
        return d.length() > 64 ? d.substring(0, 64) : d;
    }
}
