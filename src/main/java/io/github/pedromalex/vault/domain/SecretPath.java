package io.github.pedromalex.vault.domain;

import java.util.regex.Pattern;

/**
 * Where a secret lives, such as {@code payments/stripe-key}: segments separated by {@code /}.
 *
 * <p>Only one spelling of each path is accepted, so two different strings never name the same secret
 * and a policy prefix cannot be dodged (threat T4). Every segment uses letters, digits, {@code .},
 * {@code _} or {@code -}; empty segments, {@code .} and {@code ..} are refused, as are leading and
 * trailing slashes. Paths are case-sensitive and at most 256 characters long.
 */
public record SecretPath(String value) {

    private static final int MAX_LENGTH = 256;
    private static final Pattern SEGMENT = Pattern.compile("[A-Za-z0-9._-]{1,64}");

    public SecretPath {
        validate(value);
    }

    public static SecretPath of(String value) {
        return new SecretPath(value);
    }

    private static void validate(String value) {
        if (value == null || value.isEmpty()) {
            throw new InvalidSecretPathException("the secret path is empty");
        }
        if (value.length() > MAX_LENGTH) {
            throw new InvalidSecretPathException("the secret path is longer than " + MAX_LENGTH + " characters");
        }
        // -1 keeps trailing empty strings, so "a/" and "a//b" show up as empty segments.
        for (String segment : value.split("/", -1)) {
            if (!SEGMENT.matcher(segment).matches() || segment.equals(".") || segment.equals("..")) {
                throw new InvalidSecretPathException(
                        "each path segment must be 1 to 64 letters, digits, '.', '_' or '-', and not '.' or '..'");
            }
        }
    }

    /**
     * True if this path is the prefix itself or lies under it, segment by segment: {@code payments}
     * contains {@code payments/stripe-key} but not {@code payments-old/root} (threat T4).
     */
    public boolean isWithin(SecretPath prefix) {
        return value.equals(prefix.value) || value.startsWith(prefix.value + "/");
    }

    @Override
    public String toString() {
        return value;
    }
}
