package io.github.pedromalex.vault.domain;

/**
 * A routine rotation cannot start while an incident runs: the incident already gives every version a new data key
 * wrapped by the primary, and two flows rewriting the same rows would only race (ADR-0002).
 */
public class MasterKeyIncidentInProgressException extends RuntimeException {

    public MasterKeyIncidentInProgressException() {
        super("a master key incident is running; a routine rotation cannot start until it ends");
    }
}
