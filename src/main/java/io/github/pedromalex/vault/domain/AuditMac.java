package io.github.pedromalex.vault.domain;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;

/**
 * The MAC that links an audit entry to the one before it (ADR-0004). Not secret: it is stored next to the
 * entry and published in checkpoints; forging one needs the audit key, which is not in the database.
 */
public record AuditMac(byte[] bytes) {

    /** Stands in for the MAC before the first entry: 32 zero bytes, fixed forever. */
    public static final AuditMac INITIAL = new AuditMac(new byte[32]);

    public AuditMac {
        Objects.requireNonNull(bytes, "bytes");
        bytes = bytes.clone();
    }

    @Override
    public byte[] bytes() {
        return bytes.clone();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof AuditMac that && Arrays.equals(bytes, that.bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }

    @Override
    public String toString() {
        return "AuditMac[" + HexFormat.of().formatHex(bytes) + "]";
    }
}
