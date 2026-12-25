package io.github.pedromalex.vault.domain;

/** The policy is not a valid secret path followed by {@code /*}. The message never repeats the input. */
public class InvalidPathPolicyException extends RuntimeException {

    public InvalidPathPolicyException(String reason) {
        super(reason);
    }
}
