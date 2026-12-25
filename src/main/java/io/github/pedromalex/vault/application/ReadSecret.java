package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.ValueCipher;
import java.util.Optional;

/**
 * Reads a version of a secret: the master key unwraps the data key, the data key decrypts the value.
 * Both steps check the associated data, so data moved from another record, or from another version of
 * the same secret, fails (threat T2). A path outside the caller's policies is not found (T4, T9).
 *
 * <p>Every read is recorded in the audit trail (T6), and the entry is written before anything is decrypted:
 * if it cannot be written, no value is ever revealed.
 */
public class ReadSecret {

    private final SecretRepository repository;
    private final ValueCipher cipher;
    private final DataKeyWrapper wrapper;
    private final AuditTrail audit;

    public ReadSecret(SecretRepository repository, ValueCipher cipher, DataKeyWrapper wrapper, AuditTrail audit) {
        this.repository = repository;
        this.cipher = cipher;
        this.wrapper = wrapper;
        this.audit = audit;
    }

    /** A decrypted version. Close it to wipe the value. */
    public record Revealed(SecretPath path, int version, SensitiveValue value) implements AutoCloseable {

        @Override
        public void close() {
            value.destroy();
        }
    }

    /** The latest version. @throws SecretNotFoundException if no secret lives at the path, or it is forbidden */
    public Revealed read(AuthenticatedClient caller, SecretPath path) {
        SecretAccess.requirePermitted(audit, caller, AuditOperation.READ, path, null);
        return reveal(caller, path, null, repository.findLatest(path));
    }

    /** A specific version. @throws SecretNotFoundException if it never existed, was discarded or is forbidden */
    public Revealed read(AuthenticatedClient caller, SecretPath path, int version) {
        SecretAccess.requirePermitted(audit, caller, AuditOperation.READ, path, version);
        return reveal(caller, path, version, repository.findVersion(path, version));
    }

    private Revealed reveal(AuthenticatedClient caller, SecretPath path, Integer requested,
            Optional<SecretVersion> found) {
        if (found.isEmpty()) {
            throw SecretAccess.notFound(audit, caller, AuditOperation.READ, path, requested);
        }
        SecretVersion version = found.get();
        SecretAccess.allowed(audit, caller, AuditOperation.READ, path, version.version());
        return decrypt(version);
    }

    private Revealed decrypt(SecretVersion version) {
        try (DataKey key = wrapper.unwrap(version.wrappedKey(), version.associatedData())) {
            SensitiveValue value = cipher.decrypt(key, version.ciphertext(), version.associatedData());
            return new Revealed(version.path(), version.version(), value);
        }
    }
}
