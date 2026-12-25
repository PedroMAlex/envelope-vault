package io.github.pedromalex.vault.domain;

/** Stores the path policies granted to each client. */
public interface PolicyRepository {

    /**
     * Grants the policy. Granting one the client already has changes nothing.
     *
     * @throws ClientNotFoundException if no client has this id
     */
    void grant(ClientId client, PathPolicy policy);

    /** @return false if the client did not have this policy */
    boolean remove(ClientId client, PathPolicy policy);

    /** Every policy of the client; none if it has none or does not exist. */
    ClientPolicies findByClient(ClientId client);
}
