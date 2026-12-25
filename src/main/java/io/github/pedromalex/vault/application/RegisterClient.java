package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.ApiKey;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.Client;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientRepository;
import io.github.pedromalex.vault.domain.ClientScope;
import java.security.SecureRandom;

/** Registers a client application and issues its API key, shown once (threat T5). Recorded in the audit trail (T6). */
public class RegisterClient {

    private final ClientRepository repository;
    private final SecureRandom random;
    private final AuditTrail audit;

    public RegisterClient(ClientRepository repository, SecureRandom random, AuditTrail audit) {
        this.repository = repository;
        this.random = random;
        this.audit = audit;
    }

    /**
     * @throws io.github.pedromalex.vault.domain.ClientNameTakenException if the name is in use; nothing is
     *     created, so nothing is recorded either
     */
    public IssuedClient register(AuthenticatedClient admin, ClientName name, ClientScope scope) {
        ApiKey key = ApiKey.generate(random);
        Client client = new Client(ClientId.newId(), name, scope, key.hash());
        repository.create(client);
        AdminAudit.allowed(audit, admin, AuditOperation.REGISTER_CLIENT, client.id(), null);
        return new IssuedClient(client.id(), name, scope, key);
    }
}
