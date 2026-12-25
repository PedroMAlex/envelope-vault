package io.github.pedromalex.vault.domain;

import java.util.Objects;

/** A registered client application, as stored: its key is only a hash. */
public record Client(ClientId id, ClientName name, ClientScope scope, ApiKeyHash keyHash) {

    public Client {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(scope, "scope");
        Objects.requireNonNull(keyHash, "keyHash");
    }
}
