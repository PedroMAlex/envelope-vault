package io.github.pedromalex.vault.adapters.out.keys;

/**
 * The audit keyset cannot be used, so the vault refuses to start: without it no operation could be
 * audited (fail closed, ADR-0004). Messages name the problem and the path, never the file content.
 */
public class InvalidAuditKeysetException extends RuntimeException {

    InvalidAuditKeysetException(String message) {
        super(message);
    }

    InvalidAuditKeysetException(String message, Throwable cause) {
        super(message, cause);
    }
}
