package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.ApiKey;
import io.github.pedromalex.vault.domain.Client;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientRepository;
import io.github.pedromalex.vault.domain.InvalidApiKeyException;
import io.github.pedromalex.vault.domain.PolicyRepository;
import java.util.Optional;

/**
 * Finds the client behind a presented API key, with its policies (threat T4). Both are looked up on every
 * call, with no cache, so revoking a key or removing a policy takes effect on the very next request.
 */
public class AuthenticateClient {

    private final ClientRepository repository;
    private final PolicyRepository policies;

    public AuthenticateClient(ClientRepository repository, PolicyRepository policies) {
        this.repository = repository;
        this.policies = policies;
    }

    /**
     * @return the client, or empty when the key is missing, malformed, unknown or revoked. The caller gets
     *     no hint about which of these it was, so it cannot tell the client either.
     */
    public Optional<AuthenticatedClient> authenticate(String presentedKey) {
        ApiKey key;
        try {
            key = ApiKey.parse(presentedKey);
        } catch (InvalidApiKeyException e) {
            return Optional.empty();
        }
        try {
            Optional<Client> client = repository.findActiveByKeyHash(key.hash());
            return client.map(found -> new AuthenticatedClient(found, policies.findByClient(found.id())));
        } finally {
            key.value().destroy();
        }
    }

    /**
     * Finds a client again by id, with the policies it has now, for a caller that presented the key earlier and
     * kept only the id. Revoking the key makes this come back empty, as it does for the key itself.
     *
     * @return the client, or empty when it does not exist or its key was revoked
     */
    public Optional<AuthenticatedClient> reload(ClientId id) {
        return repository.findActiveById(id)
                .map(found -> new AuthenticatedClient(found, policies.findByClient(found.id())));
    }
}
