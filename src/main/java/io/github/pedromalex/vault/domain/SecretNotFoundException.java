package io.github.pedromalex.vault.domain;

/** No secret lives at the requested path. */
public class SecretNotFoundException extends RuntimeException {

    public SecretNotFoundException() {
        super("no secret at this path");
    }
}
