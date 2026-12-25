package io.github.pedromalex.vault.domain;

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;

/** The SHA-256 of an API key: what the database stores and what a presented key is looked up by. */
public record ApiKeyHash(byte[] bytes) {

    public ApiKeyHash {
        Objects.requireNonNull(bytes, "bytes");
        if (bytes.length != 32) {
            throw new IllegalArgumentException("a SHA-256 hash has 32 bytes");
        }
        bytes = bytes.clone();
    }

    @Override
    public byte[] bytes() {
        return bytes.clone();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof ApiKeyHash that && MessageDigest.isEqual(bytes, that.bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }

    @Override
    public String toString() {
        return "ApiKeyHash[***]";
    }
}
