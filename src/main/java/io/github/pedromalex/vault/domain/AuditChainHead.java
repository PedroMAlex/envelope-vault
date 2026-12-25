package io.github.pedromalex.vault.domain;

import java.util.Objects;

/** The last entry of the audit chain: its sequence and MAC, which the next entry links to (ADR-0004). */
public record AuditChainHead(long sequence, AuditMac mac) {

    public AuditChainHead {
        Objects.requireNonNull(mac, "mac");
        if (sequence < 0) {
            throw new IllegalArgumentException("the sequence cannot be negative");
        }
    }

    /** The head of a chain with no entries yet. */
    public static AuditChainHead empty() {
        return new AuditChainHead(0, AuditMac.INITIAL);
    }
}
