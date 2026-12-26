package io.github.pedromalex.vault.adapters.in.web;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Objects;

/**
 * The CSRF token of a console session (ADR-0005, decision 4; T11). It is born with the session and is required on
 * every request that changes state through the cookie. Another site can make the browser send the cookie, but cannot
 * read this value, so it cannot forge such a request. It never prints (T7).
 */
record CsrfToken(String value) {

    CsrfToken {
        Objects.requireNonNull(value, "value");
    }

    /** Compares in constant time, so the time of a refusal tells nothing about how much of a guess was right. */
    boolean matches(String presented) {
        if (presented == null) {
            return false;
        }
        return MessageDigest.isEqual(value.getBytes(StandardCharsets.UTF_8),
                presented.getBytes(StandardCharsets.UTF_8));
    }

    @Override
    public String toString() {
        return "CsrfToken[***]";
    }
}
