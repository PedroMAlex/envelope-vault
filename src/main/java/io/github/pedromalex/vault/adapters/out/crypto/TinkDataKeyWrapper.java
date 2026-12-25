package io.github.pedromalex.vault.adapters.out.crypto;

import com.google.crypto.tink.Aead;
import io.github.pedromalex.vault.domain.AssociatedData;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.MasterKeyset;
import io.github.pedromalex.vault.domain.SecretIntegrityException;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.WrappedDataKey;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Wraps data keys with the master key (KEK). New keys are wrapped by the primary KEK key; unwrapping
 * works with any enabled key, because each Tink ciphertext names the key that produced it. That is
 * what lets reads keep working during a rotation (ADR-0002).
 */
public final class TinkDataKeyWrapper implements DataKeyWrapper {

    private final Aead kek;
    private final int primaryKeyId;

    public TinkDataKeyWrapper(MasterKeyset masterKeyset) {
        byte[] material = masterKeyset.material().reveal();
        try {
            this.kek = TinkAead.fromJsonKeyset(material);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("cannot use the master keyset", e);
        } finally {
            Arrays.fill(material, (byte) 0);
        }
        this.primaryKeyId = masterKeyset.primaryKeyId();
    }

    @Override
    public int primaryKeyId() {
        return primaryKeyId;
    }

    @Override
    public WrappedDataKey wrap(DataKey key, AssociatedData associatedData) {
        byte[] material = key.material().reveal();
        try {
            return new WrappedDataKey(kek.encrypt(material, associatedData.bytes()), primaryKeyId);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("cannot wrap the data key", e);
        } finally {
            Arrays.fill(material, (byte) 0);
        }
    }

    @Override
    public DataKey unwrap(WrappedDataKey wrapped, AssociatedData associatedData) {
        byte[] material = null;
        try {
            material = kek.decrypt(wrapped.bytes(), associatedData.bytes());
            return new DataKey(SensitiveValue.of(material));
        } catch (GeneralSecurityException e) {
            throw new SecretIntegrityException("the wrapped data key failed its integrity check", e);
        } finally {
            if (material != null) {
                Arrays.fill(material, (byte) 0);
            }
        }
    }
}
