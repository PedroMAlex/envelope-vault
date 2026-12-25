package io.github.pedromalex.vault.domain;

/**
 * How an audited operation ended. The caller sees the same 404 for {@link #DENIED} and {@link #NOT_FOUND}
 * (T9); the trail tells them apart, because who tried to reach what it may not is exactly what it is for.
 * The names are part of the MAC input.
 */
public enum AuditOutcome {
    ALLOWED,
    DENIED,
    NOT_FOUND
}
