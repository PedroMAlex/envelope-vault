package io.github.pedromalex.archfixtures.compliant.domain;

public interface SecretCipher {

    byte[] encrypt(byte[] plaintext, String associatedData);
}
