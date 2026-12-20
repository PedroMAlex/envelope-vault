package io.github.pedromalex.vault.domain;

import java.util.Objects;

/**
 * A data key encrypted by the master key, safe to store next to the ciphertext.
 *
 * @param bytes    the encrypted data key
 * @param kekKeyId the id of the master key that wrapped it, so rotation knows what still depends on it
 */
public record WrappedDataKey(byte[] bytes, int kekKeyId) {

    public WrappedDataKey {
        bytes = Objects.requireNonNull(bytes, "bytes").clone();
    }

    @Override
    public byte[] bytes() {
        return bytes.clone();
    }
}
