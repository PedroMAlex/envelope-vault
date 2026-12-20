package io.github.pedromalex.vault.domain;

import java.util.List;
import java.util.Objects;

/** What a listing shows about a secret: where it lives and which versions exist. Never a value. */
public record SecretSummary(SecretPath path, List<Integer> versions) {

    public SecretSummary {
        Objects.requireNonNull(path, "path");
        versions = List.copyOf(versions);
    }
}
