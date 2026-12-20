package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AssociatedData;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.SecretId;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.ValueCipher;
import io.github.pedromalex.vault.domain.WrappedDataKey;

/**
 * Creates a secret with envelope encryption (ADR-0001): a fresh data key encrypts the value, the
 * master key wraps the data key, and both are bound to the secret id and version (threat T2). Only
 * ciphertext and the wrapped key reach the repository (threat T1).
 */
public class StoreSecret {

    private static final int FIRST_VERSION = 1;

    private final SecretRepository repository;
    private final ValueCipher cipher;
    private final DataKeyWrapper wrapper;

    public StoreSecret(SecretRepository repository, ValueCipher cipher, DataKeyWrapper wrapper) {
        this.repository = repository;
        this.cipher = cipher;
        this.wrapper = wrapper;
    }

    /** What the caller learns about the stored secret: never the value. */
    public record Stored(SecretPath path, int version) {
    }

    /** @throws io.github.pedromalex.vault.domain.SecretAlreadyExistsException if the path is taken */
    public Stored store(SecretPath path, SensitiveValue value) {
        SecretId id = SecretId.newId();
        AssociatedData associatedData = AssociatedData.of(id, FIRST_VERSION);
        try (DataKey key = cipher.newDataKey()) {
            byte[] ciphertext = cipher.encrypt(key, value, associatedData);
            WrappedDataKey wrappedKey = wrapper.wrap(key, associatedData);
            repository.createFirstVersion(new SecretVersion(id, path, FIRST_VERSION, ciphertext, wrappedKey));
        }
        return new Stored(path, FIRST_VERSION);
    }
}
