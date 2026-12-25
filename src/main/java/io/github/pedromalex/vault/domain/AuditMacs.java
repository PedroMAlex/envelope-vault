package io.github.pedromalex.vault.domain;

/**
 * Computes the MAC of audit entries with the audit key (ADR-0004). The key never leaves the crypto adapter
 * and never reaches the database, which is what keeps someone with only the database from rebuilding the chain.
 */
public interface AuditMacs {

    AuditMac compute(byte[] input);
}
