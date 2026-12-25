package io.github.pedromalex.vault.adapters.out.keys;

/** The bootstrap token file is unsafe or too weak, so the vault refuses to start. Never quotes the token. */
public class InvalidBootstrapTokenException extends RuntimeException {

    InvalidBootstrapTokenException(String message, Throwable cause) {
        super(message, cause);
    }
}
