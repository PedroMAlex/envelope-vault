package io.github.pedromalex.vault.domain;

import java.util.Objects;

/**
 * One stored version of a secret, as it sits in the database: nothing in it is readable without the
 * master key (threat T1).
 */
public record SecretVersion(SecretId id, SecretPath path, int version, byte[] ciphertext, WrappedDataKey wrappedKey) {

    public SecretVersion {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(path, "path");
        Objects.requireNonNull(wrappedKey, "wrappedKey");
        ciphertext = Objects.requireNonNull(ciphertext, "ciphertext").clone();
        if (version < 1) {
            throw new IllegalArgumentException("versions start at 1");
        }
    }

    @Override
    public byte[] ciphertext() {
        return ciphertext.clone();
    }

    public SecretVersionRef ref() {
        return new SecretVersionRef(id, version);
    }

    public AssociatedData associatedData() {
        return AssociatedData.of(id, version);
    }
}
