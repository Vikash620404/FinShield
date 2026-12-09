package com.finshield.security;

import java.time.Instant;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/** Revoked access-token ids (jti). Rows are kept only until the token would have expired anyway. */
@Component
public class Denylist {

    private final JdbcTemplate jdbc;

    public Denylist(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public void add(String jti, Instant expiresAt) {
        long now = System.currentTimeMillis();
        jdbc.update("DELETE FROM denylist WHERE expires_at < ?", now);
        jdbc.update("INSERT INTO denylist (jti, expires_at) VALUES (?, ?) ON CONFLICT (jti) DO NOTHING", jti, expiresAt.toEpochMilli());
    }

    public boolean contains(String jti) {
        Integer n = jdbc.queryForObject("SELECT COUNT(*) FROM denylist WHERE jti = ?", Integer.class, jti);
        return n != null && n > 0;
    }
}
