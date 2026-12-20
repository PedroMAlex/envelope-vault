package io.github.pedromalex.vault.adapters.out.crypto;

import io.github.pedromalex.vault.domain.AssociatedData;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.SecretIntegrityException;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.ValueCipher;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Encrypts secret values with AES256_GCM through Google Tink (ADR-0001). Each data key is a one-key
 * Tink keyset, so Tink picks the nonce; since every key encrypts a single value, nonce reuse cannot
 * happen.
 */
public final class TinkValueCipher implements ValueCipher {

    @Override
    public DataKey newDataKey() {
        try {
            byte[] keyset = TinkAead.newKeyset();
            try {
                return new DataKey(SensitiveValue.of(keyset));
            } finally {
                Arrays.fill(keyset, (byte) 0);
            }
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("cannot generate a data key", e);
        }
    }

    @Override
    public byte[] encrypt(DataKey key, SensitiveValue plaintext, AssociatedData associatedData) {
        byte[] material = key.material().reveal();
        byte[] value = plaintext.reveal();
        try {
            return TinkAead.fromBinaryKeyset(material).encrypt(value, associatedData.bytes());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("cannot encrypt the secret value", e);
        } finally {
            Arrays.fill(material, (byte) 0);
            Arrays.fill(value, (byte) 0);
        }
    }

    @Override
    public SensitiveValue decrypt(DataKey key, byte[] ciphertext, AssociatedData associatedData) {
        byte[] material = key.material().reveal();
        byte[] value = null;
        try {
            value = TinkAead.fromBinaryKeyset(material).decrypt(ciphertext, associatedData.bytes());
            return SensitiveValue.of(value);
        } catch (GeneralSecurityException e) {
            throw new SecretIntegrityException("the secret value failed its integrity check", e);
        } finally {
            Arrays.fill(material, (byte) 0);
            if (value != null) {
                Arrays.fill(value, (byte) 0);
            }
        }
    }
}
