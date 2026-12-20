package io.github.pedromalex.vault.domain;

/** Another writer created the same version of the secret first. Retrying reads the new latest version. */
public class VersionConflictException extends RuntimeException {

    public VersionConflictException() {
        super("another update to this secret happened at the same time");
    }
}
