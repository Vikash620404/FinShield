package com.finshield.audit;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * PCI DSS 10.2: records security events. Never pass passwords, tokens or full card numbers in
 * {@code detail}; card events carry the last 4 digits only.
 */
@Service
public class AuditService {

    private final JdbcTemplate jdbc;
    private final ObjectMapper json;

    public AuditService(JdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    public void record(String userId, String event, String ip, Map<String, ?> detail) {
        jdbc.update("INSERT INTO audit (user_id, event, ip, detail, ts) VALUES (?, ?, ?, CAST(? AS jsonb), ?)",
                userId, event, ip, toJson(detail), System.currentTimeMillis());
    }

    public void record(String userId, String event, String ip) {
        record(userId, event, ip, null);
    }

    /** The user's last 100 events, newest first. */
    public List<Map<String, Object>> recent(String userId) {
        return jdbc.query(
                "SELECT event, ip, detail, ts FROM audit WHERE user_id = ? ORDER BY ts DESC, id DESC LIMIT 100",
                (rs, i) -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("event", rs.getString("event"));
                    row.put("ip", rs.getString("ip"));
                    row.put("detail", fromJson(rs.getString("detail")));
                    row.put("ts", rs.getLong("ts"));
                    return row;
                },
                userId);
    }

    private String toJson(Map<String, ?> detail) {
        if (detail == null || detail.isEmpty()) {
            return null;
        }
        try {
            return json.writeValueAsString(detail);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    private JsonNode fromJson(String text) {
        if (text == null) {
            return null;
        }
        try {
            return json.readTree(text);
        } catch (JsonProcessingException e) {
            return null;
        }
    }
}
