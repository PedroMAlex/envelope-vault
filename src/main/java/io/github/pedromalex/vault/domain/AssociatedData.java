package io.github.pedromalex.vault.domain;

import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * The context every ciphertext is bound to: {@code <secret uuid>:<version>} (ADR-0001, threat T2).
 * Both layers use it, the secret value and its wrapped data key, so a ciphertext or a wrapped key
 * copied to another record no longer decrypts.
 */
public final class AssociatedData {

    private final byte[] bytes;

    private AssociatedData(byte[] bytes) {
        this.bytes = bytes;
    }

    public static AssociatedData of(SecretId id, int version) {
        Objects.requireNonNull(id, "id");
        if (version < 1) {
            throw new IllegalArgumentException("versions start at 1");
        }
        return new AssociatedData((id + ":" + version).getBytes(StandardCharsets.UTF_8));
    }

    public byte[] bytes() {
        return bytes.clone();
    }
}
