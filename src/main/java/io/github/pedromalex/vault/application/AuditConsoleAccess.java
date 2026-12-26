package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.ClientId;
import java.util.Optional;

/**
 * Records who logged in to the console, who logged out and which logins were refused (ADR-0005, decision 6; T6).
 * The session itself stays a detail of the web adapter: this only writes the entries, each in its own transaction
 * opened by the decorator in {@code config}. A failure is thrown on, so the caller can deny the login or the
 * logout instead of letting it happen without a trace (ADR-0004).
 *
 * <p>A session that times out records nothing: only what someone did enters the trail.
 */
public class AuditConsoleAccess {

    private final AuditTrail audit;

    public AuditConsoleAccess(AuditTrail audit) {
        this.audit = audit;
    }

    public void loggedIn(ClientId admin) {
        audit.record(AuditEvent.sessionOpened(admin));
    }

    public void loggedOut(ClientId admin) {
        audit.record(AuditEvent.sessionClosed(admin));
    }

    /** @param client the client whose valid key or session was refused, or empty when the key matched nobody */
    public void sessionRefused(Optional<ClientId> client) {
        audit.record(AuditEvent.sessionRefused(client.orElse(ClientId.UNKNOWN)));
    }
}
