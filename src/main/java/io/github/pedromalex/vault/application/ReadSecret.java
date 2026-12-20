package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.SecretNotFoundException;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.ValueCipher;

/**
 * Reads the latest version of a secret: the master key unwraps the data key, the data key decrypts
 * the value. Both steps check the associated data, so data moved from another record fails (T2).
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

    /**
     * @throws SecretNotFoundException if no secret lives at the path
     * @throws io.github.pedromalex.vault.domain.SecretIntegrityException if the stored data was tampered with
     */
    public SensitiveValue read(SecretPath path) {
        SecretVersion version = repository.findLatest(path).orElseThrow(SecretNotFoundException::new);
        try (DataKey key = wrapper.unwrap(version.wrappedKey(), version.associatedData())) {
            return cipher.decrypt(key, version.ciphertext(), version.associatedData());
        }
    }
}
