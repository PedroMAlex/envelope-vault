package io.github.pedromalex.vault.domain;

import java.util.Optional;

/** Stores encrypted secret versions. Never sees a value or a data key in clear. */
public interface SecretRepository {

    /** @throws SecretAlreadyExistsException if a secret already lives at the version's path */
    void createFirstVersion(SecretVersion version);

    Optional<SecretVersion> findLatest(SecretPath path);
}
