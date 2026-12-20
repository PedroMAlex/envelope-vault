package io.github.pedromalex.vault.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.domain.AssociatedData;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.SecretAlreadyExistsException;
import io.github.pedromalex.vault.domain.SecretIntegrityException;
import io.github.pedromalex.vault.domain.SecretNotFoundException;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.SensitiveValue;
import org.junit.jupiter.api.Test;

class SecretUseCasesTest {

    private static final SecretPath PATH = SecretPath.of("payments/stripe-key");
    private static final SensitiveValue VALUE = SensitiveValue.ofUtf8("example-only-value");

    private final Fakes.Repository repository = new Fakes.Repository();
    private final Fakes.Cipher cipher = new Fakes.Cipher();
    private final Fakes.Wrapper wrapper = new Fakes.Wrapper();
    private final StoreSecret store = new StoreSecret(repository, cipher, wrapper);
    private final ReadSecret read = new ReadSecret(repository, cipher, wrapper);

    @Test
    void readsBackTheStoredValue() {
        store.store(PATH, VALUE);

        assertThat(read.read(PATH)).isEqualTo(VALUE);
    }

    @Test
    void theFirstVersionIsOne() {
        StoreSecret.Stored stored = store.store(PATH, VALUE);

        assertThat(stored.version()).isEqualTo(1);
        assertThat(repository.latest.get(PATH).version()).isEqualTo(1);
    }

    @Test
    void bothLayersAreBoundToTheSecretIdAndVersion() {
        store.store(PATH, VALUE);
        SecretVersion saved = repository.latest.get(PATH);
        AssociatedData expected = AssociatedData.of(saved.id(), 1);

        try (DataKey key = wrapper.unwrap(saved.wrappedKey(), expected)) {
            assertThat(cipher.decrypt(key, saved.ciphertext(), expected)).isEqualTo(VALUE);
        }
    }

    @Test
    void recordsWhichMasterKeyWrappedTheDataKey() {
        store.store(PATH, VALUE);

        assertThat(repository.latest.get(PATH).wrappedKey().kekKeyId()).isEqualTo(Fakes.Wrapper.KEK_KEY_ID);
    }

    @Test
    void storingAnExistingPathIsRefused() {
        store.store(PATH, VALUE);

        assertThatThrownBy(() -> store.store(PATH, VALUE)).isInstanceOf(SecretAlreadyExistsException.class);
    }

    @Test
    void readingAMissingPathIsNotFound() {
        assertThatThrownBy(() -> read.read(PATH)).isInstanceOf(SecretNotFoundException.class);
    }

    @Test
    void aCiphertextMovedToAnotherSecretDoesNotDecrypt() {
        SecretPath other = SecretPath.of("payments/other");
        store.store(PATH, VALUE);
        store.store(other, SensitiveValue.ofUtf8("other-value"));
        SecretVersion victim = repository.latest.get(other);
        SecretVersion source = repository.latest.get(PATH);
        repository.latest.put(other, new SecretVersion(
                victim.id(), other, victim.version(), source.ciphertext(), source.wrappedKey()));

        assertThatThrownBy(() -> read.read(other)).isInstanceOf(SecretIntegrityException.class);
    }

    @Test
    void dataKeysAreWipedAfterUse() {
        store.store(PATH, VALUE);
        read.read(PATH);

        assertThat(cipher.issuedKeys).allSatisfy(key -> assertThat(key.material().isDestroyed()).isTrue());
        assertThat(wrapper.unwrappedKeys).allSatisfy(key -> assertThat(key.material().isDestroyed()).isTrue());
    }
}
