package io.github.pedromalex.vault.adapters.out.keys;

/**
 * The master keyset cannot be used, so the vault refuses to start (fail closed, ADR-0002).
 * Messages name the problem and the path, never the file content.
 */
public class InvalidMasterKeysetException extends RuntimeException {

    InvalidMasterKeysetException(String message) {
        super(message);
    }

    InvalidMasterKeysetException(String message, Throwable cause) {
        super(message, cause);
    }
}
