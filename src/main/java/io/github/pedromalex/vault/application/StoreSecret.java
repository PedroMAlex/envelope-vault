package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AssociatedData;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.SecretAlreadyExistsException;
import io.github.pedromalex.vault.domain.SecretId;
import io.github.pedromalex.vault.domain.SecretNotFoundException;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.ValueCipher;
import io.github.pedromalex.vault.domain.VersionConflictException;
import io.github.pedromalex.vault.domain.WrappedDataKey;
import java.util.Optional;

/**
 * Stores a new version of a secret with envelope encryption (ADR-0001). The first store creates the
 * secret; each later one adds the next version, immutable and with its own data key, and only the
 * {@value #RETAINED_VERSIONS} latest versions are kept. Every version is bound to the secret id and its
 * own number (threat T2). Only ciphertext and the wrapped key reach the repository (threat T1). Every
 * write is recorded in the audit trail with the version it created (T6).
 */
public class StoreSecret {

    /** Enough to roll back a bad update; old values do not linger forever (questionamento Q8). */
    public static final int RETAINED_VERSIONS = 5;

    private final SecretRepository repository;
    private final ValueCipher cipher;
    private final DataKeyWrapper wrapper;
    private final AuditTrail audit;

    public StoreSecret(SecretRepository repository, ValueCipher cipher, DataKeyWrapper wrapper, AuditTrail audit) {
        this.repository = repository;
        this.cipher = cipher;
        this.wrapper = wrapper;
        this.audit = audit;
    }

    /** What the caller learns about the stored secret: never the value. */
    public record Stored(SecretPath path, int version) {
    }

    /**
     * Two writers on the same path race for the same version number; the loser retries once against
     * the version the winner created.
     *
     * @throws SecretNotFoundException if the path is outside the caller's policies: a forbidden write
     *     answers like a forbidden read, and nothing is stored (T4, T9)
     * @throws VersionConflictException if the retry also lost the race
     */
    public Stored store(AuthenticatedClient caller, SecretPath path, SensitiveValue value) {
        SecretAccess.requirePermitted(audit, caller, AuditOperation.WRITE, path, null);
        Stored stored;
        try {
            stored = storeNextVersion(path, value);
        } catch (SecretAlreadyExistsException | VersionConflictException lostTheRace) {
            stored = storeNextVersion(path, value);
        }
        SecretAccess.allowed(audit, caller, AuditOperation.WRITE, path, stored.version());
        return stored;
    }

    private Stored storeNextVersion(SecretPath path, SensitiveValue value) {
        Optional<SecretVersion> latest = repository.findLatest(path);
        SecretId id = latest.map(SecretVersion::id).orElseGet(SecretId::newId);
        int version = latest.map(current -> current.version() + 1).orElse(1);
        SecretVersion sealed = seal(id, path, version, value);
        if (latest.isEmpty()) {
            repository.createFirstVersion(sealed);
        } else {
            repository.addVersion(sealed, RETAINED_VERSIONS);
        }
        return new Stored(path, version);
    }

    private SecretVersion seal(SecretId id, SecretPath path, int version, SensitiveValue value) {
        AssociatedData associatedData = AssociatedData.of(id, version);
        try (DataKey key = cipher.newDataKey()) {
            byte[] ciphertext = cipher.encrypt(key, value, associatedData);
            WrappedDataKey wrappedKey = wrapper.wrap(key, associatedData);
            return new SecretVersion(id, path, version, ciphertext, wrappedKey);
        }
    }
}
