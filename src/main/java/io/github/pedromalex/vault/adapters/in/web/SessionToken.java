package io.github.pedromalex.vault.adapters.in.web;

import java.util.Objects;

/**
 * The value of a console session cookie (ADR-0005). It works like a password while the session lasts, so it never
 * prints: logs, exceptions and debuggers see a mask (T7).
 */
record SessionToken(String value) {

    SessionToken {
        Objects.requireNonNull(value, "value");
    }

    @Override
    public String toString() {
        return "SessionToken[***]";
    }
}
