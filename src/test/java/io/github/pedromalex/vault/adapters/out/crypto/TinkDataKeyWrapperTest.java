package io.github.pedromalex.vault.adapters.out.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.adapters.out.keys.FileMasterKeyProvider;
import io.github.pedromalex.vault.domain.AssociatedData;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.MasterKeyset;
import io.github.pedromalex.vault.domain.SecretId;
import io.github.pedromalex.vault.domain.SecretIntegrityException;
import io.github.pedromalex.vault.domain.WrappedDataKey;
import io.github.pedromalex.vault.support.TestKeysets;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class TinkDataKeyWrapperTest {

    private static final AssociatedData AAD = AssociatedData.of(SecretId.newId(), 1);

    @TempDir
    Path dir;

    private MasterKeyset masterKeyset;
    private TinkDataKeyWrapper wrapper;
    private final TinkValueCipher cipher = new TinkValueCipher();

    @BeforeEach
    void loadAMasterKeyset() {
        masterKeyset = FileMasterKeyProvider.load(TestKeysets.writeMasterKeyset(dir).toString()).current();
        wrapper = new TinkDataKeyWrapper(masterKeyset);
    }

    @Test
    void unwrapsWhatItWrapped() {
        try (DataKey key = cipher.newDataKey()) {
            WrappedDataKey wrapped = wrapper.wrap(key, AAD);

            try (DataKey unwrapped = wrapper.unwrap(wrapped, AAD)) {
                assertThat(unwrapped.material()).isEqualTo(key.material());
            }
        }
    }

    @Test
    void recordsThePrimaryMasterKeyId() {
        try (DataKey key = cipher.newDataKey()) {
            assertThat(wrapper.wrap(key, AAD).kekKeyId()).isEqualTo(masterKeyset.primaryKeyId());
        }
    }

    @Test
    void anotherAssociatedDataDoesNotUnwrap() {
        try (DataKey key = cipher.newDataKey()) {
            WrappedDataKey wrapped = wrapper.wrap(key, AAD);

            assertThatThrownBy(() -> wrapper.unwrap(wrapped, AssociatedData.of(SecretId.newId(), 1)))
                    .isInstanceOf(SecretIntegrityException.class);
        }
    }

    @Test
    void anotherMasterKeyDoesNotUnwrap() {
        TinkDataKeyWrapper otherVault = new TinkDataKeyWrapper(
                FileMasterKeyProvider.load(TestKeysets.writeMasterKeyset(dir).toString()).current());
        try (DataKey key = cipher.newDataKey()) {
            WrappedDataKey wrapped = wrapper.wrap(key, AAD);

            assertThatThrownBy(() -> otherVault.unwrap(wrapped, AAD)).isInstanceOf(SecretIntegrityException.class);
        }
    }

    @Test
    void aDisabledKeyNoLongerUnwrapsWhileThePrimaryKeepsWorking() throws Exception {
        TinkDataKeyWrapper rotated = new TinkDataKeyWrapper(keysetWithNewPrimary());
        try (DataKey old = cipher.newDataKey(); DataKey fresh = cipher.newDataKey()) {
            WrappedDataKey wrappedByOld = wrapper.wrap(old, AAD);
            WrappedDataKey wrappedByNew = rotated.wrap(fresh, AAD);
            rotated.unwrap(wrappedByOld, AAD).close();

            rotated.disable(masterKeyset.primaryKeyId());

            assertThatThrownBy(() -> rotated.unwrap(wrappedByOld, AAD)).isInstanceOf(SecretIntegrityException.class);
            try (DataKey unwrapped = rotated.unwrap(wrappedByNew, AAD)) {
                assertThat(unwrapped.material()).isEqualTo(fresh.material());
            }
            assertThat(rotated.wrap(fresh, AAD).kekKeyId()).isEqualTo(rotated.primaryKeyId());
        }
    }

    @Test
    void theKeyIdsCoverEveryKeyOfTheKeysetEvenDisabledOnes() throws Exception {
        TinkDataKeyWrapper rotated = new TinkDataKeyWrapper(keysetWithNewPrimary());

        rotated.disable(masterKeyset.primaryKeyId());

        assertThat(wrapper.keyIds()).containsExactly(masterKeyset.primaryKeyId());
        assertThat(rotated.keyIds()).containsExactlyInAnyOrder(masterKeyset.primaryKeyId(), rotated.primaryKeyId());
    }

    @Test
    void thePrimaryCannotBeDisabled() {
        assertThatThrownBy(() -> wrapper.disable(wrapper.primaryKeyId())).isInstanceOf(IllegalArgumentException.class);
    }

    /** The keyset of this test with one more key promoted to primary, as the operator does before a rotation. */
    private MasterKeyset keysetWithNewPrimary() throws Exception {
        String json = new String(masterKeyset.material().reveal(), StandardCharsets.UTF_8);
        Path file = TestKeysets.writeFile(dir, TestKeysets.withNewPrimary(json), "r--------");
        return FileMasterKeyProvider.load(file.toString()).current();
    }

    @Test
    void theWrappedKeyDoesNotContainTheDataKey() {
        try (DataKey key = cipher.newDataKey()) {
            byte[] material = key.material().reveal();
            byte[] wrapped = wrapper.wrap(key, AAD).bytes();

            assertThat(indexOf(wrapped, material)).isEqualTo(-1);
        }
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }
}
