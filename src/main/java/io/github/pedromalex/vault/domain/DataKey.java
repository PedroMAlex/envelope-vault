package io.github.pedromalex.vault.domain;

import java.util.Objects;

/**
 * A data encryption key (DEK) in clear, as opaque material only the crypto adapter understands.
 * One per secret version (ADR-0001). Close it as soon as the operation ends: closing wipes it.
 */
public final class DataKey implements AutoCloseable {

    private final SensitiveValue material;

    public DataKey(SensitiveValue material) {
        this.material = Objects.requireNonNull(material, "material");
    }

    public SensitiveValue material() {
        return material;
    }

    @Override
    public void close() {
        material.destroy();
    }

    @Override
    public String toString() {
        return "DataKey[***]";
    }
}
