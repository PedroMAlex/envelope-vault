package io.github.pedromalex.vault.domain;

public class ClientNameTakenException extends RuntimeException {

    public ClientNameTakenException() {
        super("a client with this name already exists");
    }
}
