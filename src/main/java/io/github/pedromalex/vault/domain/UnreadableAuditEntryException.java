package io.github.pedromalex.vault.domain;

/**
 * A stored audit entry no longer forms an entry at all, such as a path or operation edited into something the
 * vault never writes (T6). For the chain this is tampering like any other, not a fault of the vault.
 */
public class UnreadableAuditEntryException extends RuntimeException {

    public UnreadableAuditEntryException(String message, Throwable cause) {
        super(message, cause);
    }
}
