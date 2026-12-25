package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.ApiKey;
import io.github.pedromalex.vault.domain.Client;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientRepository;
import io.github.pedromalex.vault.domain.ClientScope;
import java.security.SecureRandom;

/** Registers a client application and issues its API key, shown once (threat T5). */
public class RegisterClient {

    private final ClientRepository repository;
    private final SecureRandom random;

    public RegisterClient(ClientRepository repository, SecureRandom random) {
        this.repository = repository;
        this.random = random;
    }

    /** @throws io.github.pedromalex.vault.domain.ClientNameTakenException if the name is in use */
    public IssuedClient register(ClientName name, ClientScope scope) {
        ApiKey key = ApiKey.generate(random);
        Client client = new Client(ClientId.newId(), name, scope, key.hash());
        repository.create(client);
        return new IssuedClient(client.id(), name, scope, key);
    }
}
