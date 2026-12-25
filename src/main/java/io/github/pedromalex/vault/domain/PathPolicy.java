package io.github.pedromalex.vault.domain;

import java.util.Objects;

/**
 * Lets a client use every secret under a path prefix, written {@code payments/*} (threat T4).
 *
 * <p>The prefix matches segment by segment: {@code payments/*} covers {@code payments/x} and
 * {@code payments/a/b}, but neither {@code payments-old/x} nor {@code payments} itself. The prefix follows
 * the rules of {@link SecretPath}, so it has a single spelling and cannot hold {@code ..} or empty segments.
 * There is no policy that covers everything: each grant names the area it opens.
 */
public record PathPolicy(SecretPath prefix) {

    private static final String SUFFIX = "/*";

    public PathPolicy {
        Objects.requireNonNull(prefix, "prefix");
    }

    public static PathPolicy parse(String raw) {
        if (raw == null || !raw.endsWith(SUFFIX)) {
            throw new InvalidPathPolicyException("a policy is a secret path followed by \"/*\", like payments/*");
        }
        try {
            return new PathPolicy(SecretPath.of(raw.substring(0, raw.length() - SUFFIX.length())));
        } catch (InvalidSecretPathException e) {
            throw new InvalidPathPolicyException("the policy prefix is not a valid secret path: " + e.getMessage());
        }
    }

    /** Strictly under the prefix: the prefix path itself is not covered. */
    public boolean covers(SecretPath path) {
        return path.isWithin(prefix) && !path.equals(prefix);
    }

    @Override
    public String toString() {
        return prefix.value() + SUFFIX;
    }
}
