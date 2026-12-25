package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.AuditOutcome;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientNotFoundException;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.PolicyNotFoundException;

/**
 * Records the outcome of an admin operation (T6) and builds the refusals that carry the
 * {@link AuditedRefusal} mark, so their entry is committed while the caller still gets its usual 404.
 */
final class AdminAudit {

    private AdminAudit() {
    }

    static void allowed(AuditTrail audit, AuthenticatedClient admin, AuditOperation operation, ClientId subject,
            PathPolicy policy) {
        audit.record(AuditEvent.admin(admin.id(), operation, subject, policy, AuditOutcome.ALLOWED));
    }

    static ClientNotFoundException clientNotFound(AuditTrail audit, AuthenticatedClient admin,
            AuditOperation operation, ClientId subject, PathPolicy policy) {
        audit.record(AuditEvent.admin(admin.id(), operation, subject, policy, AuditOutcome.NOT_FOUND));
        return new RecordedClientNotFound();
    }

    static PolicyNotFoundException policyNotFound(AuditTrail audit, AuthenticatedClient admin, ClientId subject,
            PathPolicy policy) {
        audit.record(AuditEvent.admin(admin.id(), AuditOperation.REMOVE_POLICY, subject, policy,
                AuditOutcome.NOT_FOUND));
        return new RecordedPolicyNotFound();
    }

    /** A missing client whose refusal is already in the trail. */
    static final class RecordedClientNotFound extends ClientNotFoundException implements AuditedRefusal {
    }

    /** A missing policy whose refusal is already in the trail. */
    static final class RecordedPolicyNotFound extends PolicyNotFoundException implements AuditedRefusal {
    }
}
