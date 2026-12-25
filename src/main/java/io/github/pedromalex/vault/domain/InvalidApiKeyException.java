package io.github.pedromalex.vault.domain;

/** The presented text is not an API key. Never repeats it. */
public class InvalidApiKeyException extends RuntimeException {

    public InvalidApiKeyException() {
        super("not a valid API key");
    }
}
