package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.ApiKey;
import io.github.pedromalex.vault.domain.Client;
import io.github.pedromalex.vault.domain.ClientRepository;
import io.github.pedromalex.vault.domain.InvalidApiKeyException;
import java.util.Optional;

/**
 * Finds the client behind a presented API key (threat T4). The key is looked up by its SHA-256 on every
 * call, with no cache, so a revocation takes effect on the very next request.
 */
public class AuthenticateClient {

    private final ClientRepository repository;

    public AuthenticateClient(ClientRepository repository) {
        this.repository = repository;
    }

    /**
     * @return the client, or empty when the key is missing, malformed, unknown or revoked. The caller gets
     *     no hint about which of these it was, so it cannot tell the client either.
     */
    public Optional<Client> authenticate(String presentedKey) {
        ApiKey key;
        try {
            key = ApiKey.parse(presentedKey);
        } catch (InvalidApiKeyException e) {
            return Optional.empty();
        }
        try {
            return repository.findActiveByKeyHash(key.hash());
        } finally {
            key.value().destroy();
        }
    }
}
