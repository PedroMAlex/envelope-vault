package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AssociatedData;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.SecretAlreadyExistsException;
import io.github.pedromalex.vault.domain.SecretIntegrityException;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.ValueCipher;
import io.github.pedromalex.vault.domain.WrappedDataKey;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * In-memory stand-ins for the domain ports. The crypto fakes keep the one property the use cases
 * rely on: decrypting with another key or another associated data fails, like AEAD does.
 */
final class Fakes {

    private Fakes() {
    }

    static final class Repository implements SecretRepository {

        final Map<SecretPath, SecretVersion> latest = new HashMap<>();

        @Override
        public void createFirstVersion(SecretVersion version) {
            if (latest.putIfAbsent(version.path(), version) != null) {
                throw new SecretAlreadyExistsException();
            }
        }

        @Override
        public Optional<SecretVersion> findLatest(SecretPath path) {
            return Optional.ofNullable(latest.get(path));
        }
    }

    /** Ciphertexts are opaque handles; the real data stays here, keyed by handle. */
    static final class Cipher implements ValueCipher {

        private record Sealed(byte[] key, byte[] aad, byte[] plaintext) {
        }

        private final Map<String, Sealed> sealed = new HashMap<>();
        final List<DataKey> issuedKeys = new ArrayList<>();

        @Override
        public DataKey newDataKey() {
            DataKey key = new DataKey(SensitiveValue.of(uuidBytes()));
            issuedKeys.add(key);
            return key;
        }

        @Override
        public byte[] encrypt(DataKey key, SensitiveValue plaintext, AssociatedData aad) {
            byte[] handle = uuidBytes();
            sealed.put(Arrays.toString(handle), new Sealed(key.material().reveal(), aad.bytes(), plaintext.reveal()));
            return handle;
        }

        @Override
        public SensitiveValue decrypt(DataKey key, byte[] ciphertext, AssociatedData aad) {
            Sealed entry = sealed.get(Arrays.toString(ciphertext));
            if (entry == null || !Arrays.equals(entry.key(), key.material().reveal())
                    || !Arrays.equals(entry.aad(), aad.bytes())) {
                throw new SecretIntegrityException("fake decryption failed", null);
            }
            return SensitiveValue.of(entry.plaintext());
        }
    }

    static final class Wrapper implements DataKeyWrapper {

        static final int KEK_KEY_ID = 42;

        private record Wrapped(byte[] key, byte[] aad) {
        }

        private final Map<String, Wrapped> wrapped = new HashMap<>();
        final List<DataKey> unwrappedKeys = new ArrayList<>();

        @Override
        public WrappedDataKey wrap(DataKey key, AssociatedData aad) {
            byte[] handle = uuidBytes();
            wrapped.put(Arrays.toString(handle), new Wrapped(key.material().reveal(), aad.bytes()));
            return new WrappedDataKey(handle, KEK_KEY_ID);
        }

        @Override
        public DataKey unwrap(WrappedDataKey key, AssociatedData aad) {
            Wrapped entry = wrapped.get(Arrays.toString(key.bytes()));
            if (entry == null || !Arrays.equals(entry.aad(), aad.bytes())) {
                throw new SecretIntegrityException("fake unwrap failed", null);
            }
            DataKey dataKey = new DataKey(SensitiveValue.of(entry.key()));
            unwrappedKeys.add(dataKey);
            return dataKey;
        }
    }

    private static byte[] uuidBytes() {
        UUID uuid = UUID.randomUUID();
        return ByteBuffer.allocate(16).putLong(uuid.getMostSignificantBits()).putLong(uuid.getLeastSignificantBits()).array();
    }
}
