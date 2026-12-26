package io.github.pedromalex.vault.adapters.in.web;

/** A request changed state through the session cookie without the session's CSRF token or from another origin. */
class CsrfRefusedException extends RuntimeException {

    CsrfRefusedException() {
        super("the CSRF token or the Origin of a state-changing session request did not match");
    }
}
