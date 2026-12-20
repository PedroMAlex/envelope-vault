package io.github.pedromalex.vault.adapters.in.web;

/** The request is malformed in a way the client can fix. The message is safe to return. */
class InvalidRequestException extends RuntimeException {

    InvalidRequestException(String message) {
        super(message);
    }
}
