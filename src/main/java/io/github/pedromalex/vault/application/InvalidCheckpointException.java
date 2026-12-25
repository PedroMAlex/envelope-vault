package io.github.pedromalex.vault.application;

/** A checkpoint no chain can ever have published, so there is nothing to check it against (ADR-0004, item 6). */
public class InvalidCheckpointException extends RuntimeException {

    public InvalidCheckpointException(String message) {
        super(message);
    }
}
