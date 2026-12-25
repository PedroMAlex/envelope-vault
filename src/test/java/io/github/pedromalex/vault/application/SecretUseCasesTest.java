package io.github.pedromalex.vault.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.domain.AssociatedData;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.SecretIntegrityException;
import io.github.pedromalex.vault.domain.SecretNotFoundException;
import io.github.pedromalex.vault.domain.ClientPolicies;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.VersionConflictException;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

class SecretUseCasesTest {

    private static final ClientPolicies CALLER = Fakes.policies("payments/*");

    private static final SecretPath PATH = SecretPath.of("payments/stripe-key");
    private static final SensitiveValue VALUE = SensitiveValue.ofUtf8("example-only-value");

    private final Fakes.Repository repository = new Fakes.Repository();
    private final Fakes.Cipher cipher = new Fakes.Cipher();
    private final Fakes.Wrapper wrapper = new Fakes.Wrapper();
    private final StoreSecret store = new StoreSecret(repository, cipher, wrapper);
    private final ReadSecret read = new ReadSecret(repository, cipher, wrapper);

    private static SensitiveValue value(String text) {
        return SensitiveValue.ofUtf8(text);
    }

    @Nested
    class FirstVersion {

        @Test
        void readsBackTheStoredValue() {
            store.store(CALLER, PATH, VALUE);

            assertThat(read.read(CALLER, PATH).value()).isEqualTo(VALUE);
        }

        @Test
        void isVersionOne() {
            assertThat(store.store(CALLER, PATH, VALUE).version()).isEqualTo(1);
            assertThat(read.read(CALLER, PATH).version()).isEqualTo(1);
        }

        @Test
        void bothLayersAreBoundToTheSecretIdAndVersion() {
            store.store(CALLER, PATH, VALUE);
            SecretVersion saved = repository.latest(PATH);
            AssociatedData expected = AssociatedData.of(saved.id(), 1);

            try (DataKey key = wrapper.unwrap(saved.wrappedKey(), expected)) {
                assertThat(cipher.decrypt(key, saved.ciphertext(), expected)).isEqualTo(VALUE);
            }
        }

        @Test
        void recordsWhichMasterKeyWrappedTheDataKey() {
            store.store(CALLER, PATH, VALUE);

            assertThat(repository.latest(PATH).wrappedKey().kekKeyId()).isEqualTo(Fakes.Wrapper.KEK_KEY_ID);
        }

        @Test
        void readingAMissingPathIsNotFound() {
            assertThatThrownBy(() -> read.read(CALLER, PATH)).isInstanceOf(SecretNotFoundException.class);
        }
    }

    @Nested
    class Versions {

        @Test
        void storingAnExistingPathCreatesTheNextVersion() {
            store.store(CALLER, PATH, value("first"));

            StoreSecret.Stored second = store.store(CALLER, PATH, value("second"));

            assertThat(second.version()).isEqualTo(2);
            assertThat(read.read(CALLER, PATH).value()).isEqualTo(value("second"));
        }

        @Test
        void anOlderVersionCanStillBeRead() {
            store.store(CALLER, PATH, value("first"));
            store.store(CALLER, PATH, value("second"));

            ReadSecret.Revealed first = read.read(CALLER, PATH, 1);

            assertThat(first.version()).isEqualTo(1);
            assertThat(first.value()).isEqualTo(value("first"));
        }

        @Test
        void aVersionThatNeverExistedIsNotFound() {
            store.store(CALLER, PATH, VALUE);

            assertThatThrownBy(() -> read.read(CALLER, PATH, 2)).isInstanceOf(SecretNotFoundException.class);
        }

        @Test
        void everyVersionGetsItsOwnDataKeyAndKeepsTheSameIdentity() {
            store.store(CALLER, PATH, value("first"));
            SecretVersion first = repository.latest(PATH);
            store.store(CALLER, PATH, value("second"));
            SecretVersion second = repository.latest(PATH);

            assertThat(cipher.issuedKeys).hasSize(2);
            assertThat(second.id()).isEqualTo(first.id());
            assertThat(second.wrappedKey().bytes()).isNotEqualTo(first.wrappedKey().bytes());
        }

        @Test
        void onlyTheFiveLatestVersionsAreKept() {
            for (int i = 1; i <= 6; i++) {
                store.store(CALLER, PATH, value("v" + i));
            }

            assertThat(repository.versions.get(PATH).keySet()).containsExactly(2, 3, 4, 5, 6);
            assertThatThrownBy(() -> read.read(CALLER, PATH, 1)).isInstanceOf(SecretNotFoundException.class);
            assertThat(read.read(CALLER, PATH, 2).value()).isEqualTo(value("v2"));
        }

        @Test
        void aCiphertextMovedToAnotherVersionOfTheSameSecretDoesNotDecrypt() {
            store.store(CALLER, PATH, value("first"));
            SecretVersion first = repository.latest(PATH);
            store.store(CALLER, PATH, value("second"));
            SecretVersion second = repository.latest(PATH);

            repository.replace(new SecretVersion(
                    second.id(), PATH, second.version(), first.ciphertext(), first.wrappedKey()));

            assertThatThrownBy(() -> read.read(CALLER, PATH)).isInstanceOf(SecretIntegrityException.class);
        }

        @Test
        void aConcurrentWriterIsRetriedOnce() {
            store.store(CALLER, PATH, value("first"));
            repository.conflictsToSimulate = 1;

            assertThat(store.store(CALLER, PATH, value("second")).version()).isEqualTo(2);
        }

        @Test
        void repeatedConflictsAreReported() {
            store.store(CALLER, PATH, value("first"));
            repository.conflictsToSimulate = 2;

            assertThatThrownBy(() -> store.store(CALLER, PATH, value("second"))).isInstanceOf(VersionConflictException.class);
        }
    }

    @Nested
    class Isolation {

        @Test
        void aCiphertextMovedToAnotherSecretDoesNotDecrypt() {
            SecretPath other = SecretPath.of("payments/other");
            store.store(CALLER, PATH, VALUE);
            store.store(CALLER, other, value("other-value"));
            SecretVersion victim = repository.latest(other);
            SecretVersion source = repository.latest(PATH);

            repository.replace(new SecretVersion(
                    victim.id(), other, victim.version(), source.ciphertext(), source.wrappedKey()));

            assertThatThrownBy(() -> read.read(CALLER, other)).isInstanceOf(SecretIntegrityException.class);
        }

        @Test
        void dataKeysAreWipedAfterUse() {
            store.store(CALLER, PATH, VALUE);
            store.store(CALLER, PATH, value("second"));
            read.read(CALLER, PATH);
            read.read(CALLER, PATH, 1);

            assertThat(cipher.issuedKeys).allSatisfy(key -> assertThat(key.material().isDestroyed()).isTrue());
            assertThat(wrapper.unwrappedKeys).allSatisfy(key -> assertThat(key.material().isDestroyed()).isTrue());
        }
    }
}
