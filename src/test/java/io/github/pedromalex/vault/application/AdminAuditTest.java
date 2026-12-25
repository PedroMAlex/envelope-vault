package io.github.pedromalex.vault.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.BootstrapRefusedException;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.AuditOutcome;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientNameTakenException;
import io.github.pedromalex.vault.domain.ClientNotFoundException;
import io.github.pedromalex.vault.domain.ClientScope;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.PolicyNotFoundException;
import io.github.pedromalex.vault.domain.SensitiveValue;
import java.security.SecureRandom;
import org.junit.jupiter.api.Test;

/** T6: admin operations on clients, keys and policies enter the same chain, with the client they acted on. */
class AdminAuditTest {

    private static final AuthenticatedClient ADMIN = Fakes.admin();
    private static final PathPolicy PAYMENTS = PathPolicy.parse("payments/*");

    private final ClientFakes.Repository clients = new ClientFakes.Repository();
    private final ClientFakes.Policies policies = new ClientFakes.Policies(clients);
    private final Fakes.AuditChain chain = new Fakes.AuditChain();
    private final AuditTrail audit = Fakes.auditTrail(chain);
    private final RegisterClient register = new RegisterClient(clients, new SecureRandom(), audit);
    private final RevokeClient revoke = new RevokeClient(clients, audit);
    private final GrantPolicy grant = new GrantPolicy(policies, audit);
    private final RemovePolicy remove = new RemovePolicy(policies, audit);

    @Test
    void eachAdminOperationIsRecordedWithTheClientItActedOn() {
        ClientId billing = register.register(ADMIN, ClientName.of("billing"), ClientScope.CLIENT).id();
        grant.grant(ADMIN, billing, PAYMENTS);
        remove.remove(ADMIN, billing, PAYMENTS);
        revoke.revoke(ADMIN, billing);

        assertThat(chain.events()).containsExactly(
                AuditEvent.admin(ADMIN.id(), AuditOperation.REGISTER_CLIENT, billing, null, AuditOutcome.ALLOWED),
                AuditEvent.admin(ADMIN.id(), AuditOperation.GRANT_POLICY, billing, PAYMENTS, AuditOutcome.ALLOWED),
                AuditEvent.admin(ADMIN.id(), AuditOperation.REMOVE_POLICY, billing, PAYMENTS, AuditOutcome.ALLOWED),
                AuditEvent.admin(ADMIN.id(), AuditOperation.REVOKE_KEY, billing, null, AuditOutcome.ALLOWED));
    }

    @Test
    void anOperationOnAMissingClientOrPolicyIsRecordedAsNotFound() {
        ClientId missing = ClientId.newId();
        ClientId billing = register.register(ADMIN, ClientName.of("billing"), ClientScope.CLIENT).id();

        assertThatThrownBy(() -> revoke.revoke(ADMIN, missing))
                .isInstanceOf(ClientNotFoundException.class).isInstanceOf(AuditedRefusal.class);
        assertThatThrownBy(() -> grant.grant(ADMIN, missing, PAYMENTS))
                .isInstanceOf(ClientNotFoundException.class).isInstanceOf(AuditedRefusal.class);
        assertThatThrownBy(() -> remove.remove(ADMIN, billing, PAYMENTS))
                .isInstanceOf(PolicyNotFoundException.class).isInstanceOf(AuditedRefusal.class);

        assertThat(chain.events()).containsSubsequence(
                AuditEvent.admin(ADMIN.id(), AuditOperation.REVOKE_KEY, missing, null, AuditOutcome.NOT_FOUND),
                AuditEvent.admin(ADMIN.id(), AuditOperation.GRANT_POLICY, missing, PAYMENTS, AuditOutcome.NOT_FOUND),
                AuditEvent.admin(ADMIN.id(), AuditOperation.REMOVE_POLICY, billing, PAYMENTS, AuditOutcome.NOT_FOUND));
    }

    @Test
    void theFirstAdminIsRecordedAsRegisteringItselfAndARefusedBootstrapLeavesNoEntry() {
        BootstrapAdmin bootstrap = new BootstrapAdmin(ClientFakes.token("one-time-token-for-this-test"), clients,
                new SecureRandom(), audit);

        ClientId first = bootstrap.bootstrap(SensitiveValue.ofUtf8("one-time-token-for-this-test"),
                ClientName.of("first-admin")).id();
        assertThatThrownBy(() -> bootstrap.bootstrap(SensitiveValue.ofUtf8("wrong"), ClientName.of("second")))
                .isInstanceOf(BootstrapRefusedException.class);

        assertThat(chain.events()).containsExactly(
                AuditEvent.admin(first, AuditOperation.REGISTER_CLIENT, first, null, AuditOutcome.ALLOWED));
    }

    @Test
    void aTakenNameIsRefusedWithoutAnEntry() {
        register.register(ADMIN, ClientName.of("billing"), ClientScope.CLIENT);

        assertThatThrownBy(() -> register.register(ADMIN, ClientName.of("billing"), ClientScope.CLIENT))
                .isInstanceOf(ClientNameTakenException.class);
        assertThat(chain.events()).hasSize(1);
    }

    @Test
    void whenTheEntryCannotBeWrittenTheAdminOperationFails() {
        chain.failNextAppend = true;

        assertThatThrownBy(() -> register.register(ADMIN, ClientName.of("billing"), ClientScope.CLIENT))
                .isInstanceOf(IllegalStateException.class);
    }
}
