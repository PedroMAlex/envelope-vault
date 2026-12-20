package io.github.pedromalex.vault.adapters.out.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.domain.AssociatedData;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.SecretId;
import io.github.pedromalex.vault.domain.SecretIntegrityException;
import io.github.pedromalex.vault.domain.SensitiveValue;
import org.junit.jupiter.api.Test;

class TinkValueCipherTest {

    private static final SensitiveValue VALUE = SensitiveValue.ofUtf8("example-only-value");
    private static final AssociatedData AAD = AssociatedData.of(SecretId.newId(), 1);

    private final TinkValueCipher cipher = new TinkValueCipher();

    @Test
    void decryptsWhatItEncrypted() {
        try (DataKey key = cipher.newDataKey()) {
            byte[] ciphertext = cipher.encrypt(key, VALUE, AAD);

            assertThat(cipher.decrypt(key, ciphertext, AAD)).isEqualTo(VALUE);
        }
    }

    @Test
    void ciphertextDoesNotContainThePlaintext() {
        try (DataKey key = cipher.newDataKey()) {
            assertThat(new String(cipher.encrypt(key, VALUE, AAD))).doesNotContain("example-only-value");
        }
    }

    @Test
    void anotherAssociatedDataDoesNotDecrypt() {
        try (DataKey key = cipher.newDataKey()) {
            byte[] ciphertext = cipher.encrypt(key, VALUE, AAD);
            AssociatedData otherRecord = AssociatedData.of(SecretId.newId(), 1);

            assertThatThrownBy(() -> cipher.decrypt(key, ciphertext, otherRecord))
                    .isInstanceOf(SecretIntegrityException.class);
        }
    }

    @Test
    void anotherDataKeyDoesNotDecrypt() {
        try (DataKey key = cipher.newDataKey(); DataKey other = cipher.newDataKey()) {
            byte[] ciphertext = cipher.encrypt(key, VALUE, AAD);

            assertThatThrownBy(() -> cipher.decrypt(other, ciphertext, AAD)).isInstanceOf(SecretIntegrityException.class);
        }
    }

    @Test
    void alteredCiphertextDoesNotDecrypt() {
        try (DataKey key = cipher.newDataKey()) {
            byte[] ciphertext = cipher.encrypt(key, VALUE, AAD);
            ciphertext[ciphertext.length - 1] ^= 1;

            assertThatThrownBy(() -> cipher.decrypt(key, ciphertext, AAD)).isInstanceOf(SecretIntegrityException.class);
        }
    }

    @Test
    void everyDataKeyIsNew() {
        try (DataKey first = cipher.newDataKey(); DataKey second = cipher.newDataKey()) {
            assertThat(first.material()).isNotEqualTo(second.material());
        }
    }
}
