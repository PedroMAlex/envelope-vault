package io.github.pedromalex.archfixtures.compliant.application;

import io.github.pedromalex.archfixtures.compliant.domain.SecretCipher;
import io.github.pedromalex.archfixtures.compliant.domain.SecretValue;

public class StoreSecret {

    private final SecretCipher cipher;

    public StoreSecret(SecretCipher cipher) {
        this.cipher = cipher;
    }

    public byte[] store(SecretValue value) {
        return cipher.encrypt(value.bytes(), "id:" + value.version());
    }
}
