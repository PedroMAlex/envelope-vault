package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientNotFoundException;
import io.github.pedromalex.vault.domain.ClientRepository;

/** Revokes a client's API key: from the next request on, the key authenticates nobody. Recorded in the audit trail (T6). */
public class RevokeClient {

    private final ClientRepository repository;
    private final AuditTrail audit;

    public RevokeClient(ClientRepository repository, AuditTrail audit) {
        this.repository = repository;
        this.audit = audit;
    }

    /** @throws ClientNotFoundException if no client has this id */
    public void revoke(AuthenticatedClient admin, ClientId id) {
        if (!repository.revoke(id)) {
            throw AdminAudit.clientNotFound(audit, admin, AuditOperation.REVOKE_KEY, id, null);
        }
        AdminAudit.allowed(audit, admin, AuditOperation.REVOKE_KEY, id, null);
    }
}
