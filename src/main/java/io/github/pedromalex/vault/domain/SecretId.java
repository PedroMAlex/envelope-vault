package io.github.pedromalex.vault.domain;

import java.util.Objects;
import java.util.UUID;

/**
 * The internal, immutable identity of a secret. Unlike the path, it never changes, which is why it,
 * and not the path, goes into the associated data (ADR-0001).
 */
public record SecretId(UUID value) {

    public SecretId {
        Objects.requireNonNull(value, "value");
    }

    public static SecretId newId() {
        return new SecretId(UUID.randomUUID());
    }

    @Override
    public String toString() {
        return value.toString();
    }
}
