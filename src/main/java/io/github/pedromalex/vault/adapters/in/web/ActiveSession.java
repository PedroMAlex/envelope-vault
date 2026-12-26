package io.github.pedromalex.vault.adapters.in.web;

import java.time.Instant;
import java.util.Objects;

/**
 * The console session that authenticated a request: its cookie value, its CSRF token and when it ends if left alone.
 */
record ActiveSession(SessionToken token, CsrfToken csrfToken, Instant expiresAt) {

    ActiveSession {
        Objects.requireNonNull(token, "token");
        Objects.requireNonNull(csrfToken, "csrfToken");
        Objects.requireNonNull(expiresAt, "expiresAt");
    }
}
