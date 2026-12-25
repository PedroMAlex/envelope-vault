package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.ClientPolicies;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.SecretNotFoundException;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.ValueCipher;

/**
 * Reads a version of a secret: the master key unwraps the data key, the data key decrypts the value.
 * Both steps check the associated data, so data moved from another record, or from another version of
 * the same secret, fails (threat T2). A path outside the caller's policies is not found (T4, T9).
 */
public class ReadSecret {

    private final SecretRepository repository;
    private final ValueCipher cipher;
    private final DataKeyWrapper wrapper;

    public ReadSecret(SecretRepository repository, ValueCipher cipher, DataKeyWrapper wrapper) {
        this.repository = repository;
        this.cipher = cipher;
        this.wrapper = wrapper;
    }

    /** A decrypted version. Close it to wipe the value. */
    public record Revealed(SecretPath path, int version, SensitiveValue value) implements AutoCloseable {

        @Override
        public void close() {
            value.destroy();
        }
    }

    /** The latest version. @throws SecretNotFoundException if no secret lives at the path, or it is forbidden */
    public Revealed read(ClientPolicies caller, SecretPath path) {
        SecretAccess.requirePermitted(caller, path);
        return reveal(repository.findLatest(path).orElseThrow(SecretNotFoundException::new));
    }

    /** A specific version. @throws SecretNotFoundException if it never existed, was discarded or is forbidden */
    public Revealed read(ClientPolicies caller, SecretPath path, int version) {
        SecretAccess.requirePermitted(caller, path);
        return reveal(repository.findVersion(path, version).orElseThrow(SecretNotFoundException::new));
    }

    private Revealed reveal(SecretVersion version) {
        try (DataKey key = wrapper.unwrap(version.wrappedKey(), version.associatedData())) {
            SensitiveValue value = cipher.decrypt(key, version.ciphertext(), version.associatedData());
            return new Revealed(version.path(), version.version(), value);
        }
    }
}
