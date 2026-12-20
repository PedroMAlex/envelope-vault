package io.github.pedromalex.vault.domain;

/** Encrypts secret values with their own data key (ADR-0001). Implemented with Google Tink. */
public interface ValueCipher {

    /** A new, random data key. */
    DataKey newDataKey();

    byte[] encrypt(DataKey key, SensitiveValue plaintext, AssociatedData associatedData);

    /** @throws SecretIntegrityException if the ciphertext was altered or belongs to another record */
    SensitiveValue decrypt(DataKey key, byte[] ciphertext, AssociatedData associatedData);
}
