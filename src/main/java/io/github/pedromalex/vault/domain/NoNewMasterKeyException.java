package io.github.pedromalex.vault.domain;

/**
 * The response to a leaked master key needs a new KEK key to wrap the new data keys with. A keyset that holds only
 * its primary means the operator has not added and promoted one yet, so the flow would wrap everything with the key
 * that leaked (ADR-0002).
 */
public class NoNewMasterKeyException extends RuntimeException {

    public NoNewMasterKeyException() {
        super("the master keyset holds only its primary; add a new key, promote it and restart the vault first");
    }
}
