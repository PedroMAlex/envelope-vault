package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.ApiKey;
import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.AuditOutcome;
import io.github.pedromalex.vault.domain.BootstrapRefusedException;
import io.github.pedromalex.vault.domain.BootstrapToken;
import io.github.pedromalex.vault.domain.Client;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientRepository;
import io.github.pedromalex.vault.domain.ClientScope;
import io.github.pedromalex.vault.domain.SensitiveValue;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Creates the first administrator from a one-time token the operator placed in a file, so the vault
 * never starts with a default credential. Works once: afterwards, and with a wrong or missing token,
 * it refuses the same way.
 *
 * <p>The new admin is recorded in the audit trail as registering itself (T6): there is no other client yet to
 * name as the one who acted. Refusals are not recorded, because no client stands behind them.
 */
public class BootstrapAdmin {

    private final BootstrapToken token;
    private final ClientRepository repository;
    private final SecureRandom random;
    private final AuditTrail audit;

    public BootstrapAdmin(BootstrapToken token, ClientRepository repository, SecureRandom random, AuditTrail audit) {
        this.token = token;
        this.repository = repository;
        this.random = random;
        this.audit = audit;
    }

    /** @throws BootstrapRefusedException if disabled, the token does not match, or it already happened */
    public IssuedClient bootstrap(SensitiveValue presentedToken, ClientName name) {
        SensitiveValue expected = token.current().orElseThrow(BootstrapRefusedException::new);
        if (!sameToken(presentedToken, expected)) {
            throw new BootstrapRefusedException();
        }
        ApiKey key = ApiKey.generate(random);
        Client admin = new Client(ClientId.newId(), name, ClientScope.ADMIN, key.hash());
        repository.createFirstAdmin(admin);
        audit.record(AuditEvent.admin(admin.id(), AuditOperation.REGISTER_CLIENT, admin.id(), null,
                AuditOutcome.ALLOWED));
        return new IssuedClient(admin.id(), name, ClientScope.ADMIN, key);
    }

    /** Compares digests in constant time, so neither the content nor the length leaks through timing. */
    private static boolean sameToken(SensitiveValue presented, SensitiveValue expected) {
        return MessageDigest.isEqual(sha256(presented), sha256(expected));
    }

    private static byte[] sha256(SensitiveValue value) {
        byte[] bytes = value.reveal();
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("every Java runtime provides SHA-256", e);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }
}
