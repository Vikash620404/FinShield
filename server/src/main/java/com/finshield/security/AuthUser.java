package com.finshield.security;

import java.time.Instant;

/** The caller, taken from a verified access token. Injected with @AuthenticationPrincipal. */
public record AuthUser(String id, String email, String jti, Instant expiresAt) {}
