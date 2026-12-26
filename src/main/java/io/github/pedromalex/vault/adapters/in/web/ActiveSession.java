package io.github.pedromalex.vault.adapters.in.web;

import java.time.Instant;
import java.util.Objects;

/** The console session that authenticated a request: its cookie value and when it ends if left alone. */
record ActiveSession(SessionToken token, Instant expiresAt) {

    ActiveSession {
        Objects.requireNonNull(token, "token");
        Objects.requireNonNull(expiresAt, "expiresAt");
    }
}
