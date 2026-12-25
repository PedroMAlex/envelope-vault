package io.github.pedromalex.vault.domain;

/** The client does not have the policy that was to be removed. */
public class PolicyNotFoundException extends RuntimeException {

    public PolicyNotFoundException() {
        super("the client does not have this policy");
    }
}
