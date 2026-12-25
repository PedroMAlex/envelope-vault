package io.github.pedromalex.vault.domain;

/**
 * The bootstrap is not possible: it is disabled, the token is wrong, or it already happened. One
 * exception and one message for all three, so a caller cannot tell which.
 */
public class BootstrapRefusedException extends RuntimeException {

    public BootstrapRefusedException() {
        super("bootstrap refused");
    }
}
