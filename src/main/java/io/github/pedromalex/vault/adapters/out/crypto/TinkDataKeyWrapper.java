package io.github.pedromalex.vault.adapters.out.crypto;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeyStatus;
import com.google.crypto.tink.KeysetHandle;
import io.github.pedromalex.vault.domain.AssociatedData;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.MasterKeyset;
import io.github.pedromalex.vault.domain.SecretIntegrityException;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.WrappedDataKey;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Wraps data keys with the master key (KEK). New keys are wrapped by the primary KEK key; unwrapping
 * works with any enabled key, because each Tink ciphertext names the key that produced it. That is
 * what lets reads keep working during a rotation (ADR-0002).
 *
 * <p>Once a rotation retires a key, {@link #disable(int)} stops unwrapping with it. Only the copy in memory
 * changes: the vault never writes the keyset file, so a restart has the key disabled again from what the database
 * records.
 */
public final class TinkDataKeyWrapper implements DataKeyWrapper {

    private final int primaryKeyId;
    private final Set<Integer> keyIds;
    // Only disable() reads or replaces the handle, under the lock. Wrap and unwrap read the primitive alone, so
    // it is volatile: a request sees the keyset either before a key was disabled or after.
    private KeysetHandle keyset;
    private volatile Aead kek;

    public TinkDataKeyWrapper(MasterKeyset masterKeyset) {
        byte[] material = masterKeyset.material().reveal();
        try {
            this.keyset = TinkAead.parseJsonKeyset(material);
            this.kek = TinkAead.aead(keyset);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("cannot use the master keyset", e);
        } finally {
            Arrays.fill(material, (byte) 0);
        }
        this.primaryKeyId = masterKeyset.primaryKeyId();
        Set<Integer> ids = new HashSet<>();
        for (int i = 0; i < keyset.size(); i++) {
            ids.add(keyset.getAt(i).getId());
        }
        this.keyIds = Set.copyOf(ids);
    }

    @Override
    public int primaryKeyId() {
        return primaryKeyId;
    }

    @Override
    public Set<Integer> keyIds() {
        return keyIds;
    }

    @Override
    public synchronized void disable(int keyId) {
        if (keyId == primaryKeyId) {
            throw new IllegalArgumentException("the primary master key cannot be disabled");
        }
        // A key the keyset does not hold has nothing left to disable. The builder keeps the entries in the order of
        // the handle, and only the handle tells their ids.
        KeysetHandle.Builder builder = KeysetHandle.newBuilder(keyset);
        for (int i = 0; i < keyset.size(); i++) {
            if (keyset.getAt(i).getId() == keyId) {
                builder.getAt(i).setStatus(KeyStatus.DISABLED);
            }
        }
        try {
            KeysetHandle disabled = builder.build();
            kek = TinkAead.aead(disabled);
            keyset = disabled;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("cannot disable the master key " + keyId, e);
        }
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
