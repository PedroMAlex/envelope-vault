package io.github.pedromalex.vault.domain;

/**
 * Computes the MAC of audit entries with the audit key (ADR-0004). The key never leaves the crypto adapter
 * and never reaches the database, which is what keeps someone with only the database from rebuilding the chain.
 */
public interface AuditMacs {

    AuditMac compute(byte[] input);

    /**
     * Whether {@code mac} is the MAC of {@code input} under the audit key, or under an older key of the keyset
     * after a rotation. False for anything else, including a MAC computed without the key.
     */
    boolean verify(byte[] input, AuditMac mac);
}
