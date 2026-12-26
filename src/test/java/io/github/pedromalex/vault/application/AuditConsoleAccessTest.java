package io.github.pedromalex.vault.application;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.AuditOutcome;
import io.github.pedromalex.vault.domain.ClientId;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** ADR-0005, decision 6, and T6: opening and closing a console session, and a refused login, enter the chain. */
class AuditConsoleAccessTest {

    private static final ClientId NIL = new ClientId(new UUID(0, 0));

    private final Fakes.AuditChain chain = new Fakes.AuditChain();
    private final AuditConsoleAccess access = new AuditConsoleAccess(Fakes.auditTrail(chain));

    @Test
    void aLoginAndALogoutAreRecordedWithTheAdmin() {
        ClientId admin = ClientId.newId();

        access.loggedIn(admin);
        access.loggedOut(admin);

        assertThat(chain.events()).containsExactly(
                event(admin, AuditOperation.OPEN_SESSION, AuditOutcome.ALLOWED),
                event(admin, AuditOperation.CLOSE_SESSION, AuditOutcome.ALLOWED));
    }

    @Test
    void aRefusedLoginIsADeniedOpeningWithTheClientWhenKnown() {
        ClientId known = ClientId.newId();

        access.sessionRefused(Optional.of(known));
        access.sessionRefused(Optional.empty());

        assertThat(chain.events()).containsExactly(
                event(known, AuditOperation.OPEN_SESSION, AuditOutcome.DENIED),
                event(NIL, AuditOperation.OPEN_SESSION, AuditOutcome.DENIED));
    }

    private static AuditEvent event(ClientId client, AuditOperation operation, AuditOutcome outcome) {
        return new AuditEvent(client, operation, Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), outcome);
    }
}
