package io.github.pedromalex.vault.domain;

/** A secret already lives at this path. */
public class SecretAlreadyExistsException extends RuntimeException {

    public SecretAlreadyExistsException() {
        super("a secret already exists at this path");
    }
}
