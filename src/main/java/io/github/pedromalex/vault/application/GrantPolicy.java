package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientNotFoundException;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.PolicyRepository;

/** Lets a client use the secrets under a prefix, from its next request on (T4). Recorded in the audit trail (T6). */
public class GrantPolicy {

    private final PolicyRepository repository;
    private final AuditTrail audit;

    public GrantPolicy(PolicyRepository repository, AuditTrail audit) {
        this.repository = repository;
        this.audit = audit;
    }

    /**
     * Granting a policy the client already has changes nothing, but is recorded like any other grant.
     *
     * @throws ClientNotFoundException if no client has this id
     */
    public void grant(AuthenticatedClient admin, ClientId client, PathPolicy policy) {
        try {
            repository.grant(client, policy);
        } catch (ClientNotFoundException missing) {
            throw AdminAudit.clientNotFound(audit, admin, AuditOperation.GRANT_POLICY, client, policy);
        }
        AdminAudit.allowed(audit, admin, AuditOperation.GRANT_POLICY, client, policy);
    }
}
