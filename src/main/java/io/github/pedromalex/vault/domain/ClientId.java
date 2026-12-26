package io.github.pedromalex.vault.domain;

import java.util.Objects;
import java.util.UUID;

public record ClientId(UUID value) {

    /**
     * Stands in, in the audit trail, for the client behind a refused console login whose key matched nobody: the
     * trail always names a client, and its MAC encodes one in a fixed 16 bytes (ADR-0004). It is the nil UUID,
     * which {@link #newId()} never produces, as it only makes random (version 4) UUIDs.
     */
    public static final ClientId UNKNOWN = new ClientId(new UUID(0, 0));

    public ClientId {
        Objects.requireNonNull(value, "value");
    }

    public static ClientId newId() {
        return new ClientId(UUID.randomUUID());
    }

    @Override
    public String toString() {
        return value.toString();
    }
}
