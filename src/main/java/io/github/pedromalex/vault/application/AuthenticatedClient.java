package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.Client;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientPolicies;
import io.github.pedromalex.vault.domain.ClientScope;
import java.util.Objects;

/** The client behind a request, with the policies it had when the request arrived. */
public record AuthenticatedClient(Client client, ClientPolicies policies) {

    public AuthenticatedClient {
        Objects.requireNonNull(client, "client");
        Objects.requireNonNull(policies, "policies");
    }

    public ClientId id() {
        return client.id();
    }

    public ClientScope scope() {
        return client.scope();
    }
}
