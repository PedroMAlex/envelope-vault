package io.github.pedromalex.vault.domain;

import java.util.Objects;

/**
 * The key that authenticates the audit chain (ADR-0004): a keyset of its own, separate from the master key.
 * The material is only ever read by the crypto adapter.
 *
 * @param material the serialized keyset; masked whenever printed
 */
public record AuditKeyset(SensitiveValue material) {

    public AuditKeyset {
        Objects.requireNonNull(material, "material");
    }
}
