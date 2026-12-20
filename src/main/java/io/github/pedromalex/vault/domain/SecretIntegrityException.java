package io.github.pedromalex.vault.domain;

/**
 * Stored data failed its authenticity check: a ciphertext or wrapped key was altered, or moved from
 * another record (threat T2). Never carries the data itself.
 */
public class SecretIntegrityException extends RuntimeException {

    public SecretIntegrityException(String message, Throwable cause) {
        super(message, cause);
    }
}
