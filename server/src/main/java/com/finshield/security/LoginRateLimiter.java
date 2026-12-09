package com.finshield.security;

import com.finshield.config.AppProperties;
import com.finshield.error.ApiException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;

/**
 * Login attempts per IP address in a sliding window (default 20 per 15 minutes).
 * In memory, so it resets on restart; a multi-server deployment would keep this in Redis.
 */
@Component
public class LoginRateLimiter {

    private static final int MAX_TRACKED_IPS = 10_000;

    private final Map<String, Deque<Long>> attempts = new ConcurrentHashMap<>();
    private final int limit;
    private final long windowMillis;

    public LoginRateLimiter(AppProperties props) {
        this.limit = props.getSecurity().getLoginRateLimit();
        this.windowMillis = props.getSecurity().getLoginRateWindow().toMillis();
    }

    /** Counts one attempt from this IP, or throws 429 when the window is already full. */
    public void check(String ip) {
        long now = System.currentTimeMillis();
        long windowStart = now - windowMillis;
        if (attempts.size() > MAX_TRACKED_IPS) {
            attempts.values().removeIf(q -> {
                synchronized (q) {
                    return q.isEmpty() || q.peekLast() < windowStart;
                }
            });
        }
        Deque<Long> q = attempts.computeIfAbsent(ip, k -> new ArrayDeque<>());
        synchronized (q) {
            while (!q.isEmpty() && q.peekFirst() < windowStart) {
                q.pollFirst();
            }
            if (q.size() >= limit) {
                throw new ApiException(429, "Too many login attempts. Try again later.");
            }
            q.addLast(now);
        }
    }
}
