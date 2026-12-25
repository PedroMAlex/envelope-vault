package io.github.pedromalex.vault.domain;

/** No client has the given id. */
public class ClientNotFoundException extends RuntimeException {

    public ClientNotFoundException() {
        super("no client with this id");
    }
}
