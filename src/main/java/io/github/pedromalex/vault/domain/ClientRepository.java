package io.github.pedromalex.vault.domain;

/** Stores clients. Sees only the hash of each key. */
public interface ClientRepository {

    /** @throws ClientNameTakenException if another client has the same name */
    void create(Client client);

    /**
     * Creates the first administrator and marks the bootstrap as done, atomically, so that it can
     * happen only once even under concurrent requests.
     *
     * @throws BootstrapRefusedException if the bootstrap was already done
     */
    void createFirstAdmin(Client admin);
}
