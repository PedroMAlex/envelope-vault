package io.github.pedromalex.vault.domain;

import java.util.Objects;

/** Points at one stored version of a secret, without its content: where a rotation stopped, for instance. */
public record SecretVersionRef(SecretId secretId, int version) {

    public SecretVersionRef {
        Objects.requireNonNull(secretId, "secretId");
        if (version < 1) {
            throw new IllegalArgumentException("versions start at 1");
        }
    }
}
