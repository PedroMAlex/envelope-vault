package io.github.pedromalex.vault.domain;

/**
 * What a client may do. A {@code CLIENT} reads and writes secrets within its policies; an {@code ADMIN}
 * manages clients, policies and keys but never reads secret values (separation of duties).
 */
public enum ClientScope {
    CLIENT,
    ADMIN
}
