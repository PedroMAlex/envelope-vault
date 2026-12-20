package io.github.pedromalex.vault.domain;

/** The path does not follow the rules of {@link SecretPath}. The message never repeats the input. */
public class InvalidSecretPathException extends RuntimeException {

    public InvalidSecretPathException(String reason) {
        super(reason);
    }
}
