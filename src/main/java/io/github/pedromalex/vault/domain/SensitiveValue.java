package io.github.pedromalex.vault.domain;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;

/**
 * Bytes that must never leak: secret values, data keys, keyset material and API keys (threat T7).
 *
 * <p>The value only leaves this object through {@link #reveal()}, an explicit call that is easy to
 * find in a review. Everything that turns objects into text by accident — {@code toString()}, string
 * concatenation, log formatting, exception messages — sees a fixed mask that does not even reveal the
 * length. The class is not {@link java.io.Serializable} and has no property getter for the value, so
 * Java and JSON serialization cannot write it either.
 *
 * <p>Instances are mutable only in one direction: {@link #destroy()} overwrites the bytes with zeros so
 * the value does not linger in memory longer than needed. It is also {@link AutoCloseable}, for use in
 * try-with-resources.
 *
 * <p>Not thread-safe: an instance is meant to live inside one operation, on one thread. Destroying it
 * while another thread reveals it may hand out zeroed bytes.
 */
public final class SensitiveValue implements AutoCloseable {

    private static final String MASK = "SensitiveValue[***]";

    private final byte[] bytes;
    private boolean destroyed;

    private SensitiveValue(byte[] bytes) {
        this.bytes = bytes;
    }

    /** Copies the given bytes; later changes to the array do not affect this value. */
    public static SensitiveValue of(byte[] bytes) {
        Objects.requireNonNull(bytes, "bytes");
        return new SensitiveValue(bytes.clone());
    }

    /**
     * Encodes the text as UTF-8. The {@code String} itself stays in the heap until garbage collection
     * and cannot be wiped, so {@link #destroy()} only clears this object's copy. Prefer
     * {@link #of(byte[])} whenever the bytes can be read without going through a {@code String}.
     */
    public static SensitiveValue ofUtf8(String text) {
        Objects.requireNonNull(text, "text");
        return new SensitiveValue(text.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Returns a copy of the bytes. The caller owns the copy and should overwrite it when done.
     *
     * @throws IllegalStateException if the value was destroyed
     */
    public byte[] reveal() {
        if (destroyed) {
            throw new IllegalStateException("the value was destroyed");
        }
        return bytes.clone();
    }

    /** Overwrites the bytes with zeros. Idempotent. */
    public void destroy() {
        Arrays.fill(bytes, (byte) 0);
        destroyed = true;
    }

    public boolean isDestroyed() {
        return destroyed;
    }

    @Override
    public void close() {
        destroy();
    }

    /**
     * Compares in time that does not depend on where the first different byte is, so a comparison
     * cannot be used to guess a value byte by byte. A destroyed value equals nothing but itself.
     */
    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof SensitiveValue that) || destroyed || that.destroyed) {
            return false;
        }
        return MessageDigest.isEqual(bytes, that.bytes);
    }

    /**
     * Constant on purpose: a hash derived from the bytes would leak information about them. These
     * values are not meant to be keys of hash-based collections.
     */
    @Override
    public int hashCode() {
        return 0;
    }

    @Override
    public String toString() {
        return MASK;
    }
}
