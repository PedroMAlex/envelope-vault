package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.PolicyNotFoundException;
import io.github.pedromalex.vault.domain.PolicyRepository;

/** Takes a policy away from a client, from its next request on (T4). Recorded in the audit trail (T6). */
public class RemovePolicy {

    private final PolicyRepository repository;
    private final AuditTrail audit;

    public RemovePolicy(PolicyRepository repository, AuditTrail audit) {
        this.repository = repository;
        this.audit = audit;
    }

    /** @throws PolicyNotFoundException if the client does not have the policy, or does not exist */
    public void remove(AuthenticatedClient admin, ClientId client, PathPolicy policy) {
        if (!repository.remove(client, policy)) {
            throw AdminAudit.policyNotFound(audit, admin, client, policy);
        }
        AdminAudit.allowed(audit, admin, AuditOperation.REMOVE_POLICY, client, policy);
    }
}
