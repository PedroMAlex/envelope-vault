package io.github.pedromalex.vault.domain;

import java.util.regex.Pattern;

/** A human-readable, unique name for a client application, such as {@code billing}. */
public record ClientName(String value) {

    private static final Pattern FORMAT = Pattern.compile("[A-Za-z0-9._-]{1,64}");

    public ClientName {
        if (value == null || !FORMAT.matcher(value).matches()) {
            throw new IllegalArgumentException("a client name is 1 to 64 letters, digits, '.', '_' or '-'");
        }
    }

    public static ClientName of(String value) {
        return new ClientName(value);
    }

    @Override
    public String toString() {
        return value;
    }
}
