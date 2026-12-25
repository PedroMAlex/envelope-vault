package io.github.pedromalex.vault.adapters.in.web;

/** The key is valid but its scope does not allow this route. */
class ForbiddenException extends RuntimeException {

    ForbiddenException() {
        super("the API key's scope does not allow this route");
    }
}
