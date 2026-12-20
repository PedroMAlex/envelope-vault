package io.github.pedromalex.vault.domain;

import java.util.List;
import java.util.Optional;

/** Stores encrypted secret versions. Never sees a value or a data key in clear. */
public interface SecretRepository {

    /** @throws SecretAlreadyExistsException if a secret already lives at the version's path */
    void createFirstVersion(SecretVersion version);

    /**
     * Adds a version to an existing secret and deletes every version older than the {@code retained}
     * latest ones, with their wrapped data keys, in one transaction.
     *
     * @throws VersionConflictException if that version number was taken by a concurrent writer
     */
    void addVersion(SecretVersion version, int retained);

    Optional<SecretVersion> findLatest(SecretPath path);

    /** Empty if the version never existed or was already discarded. */
    Optional<SecretVersion> findVersion(SecretPath path, int version);

    /** Paths and version numbers, sorted by path, of the secrets within the prefix, or of all of them. */
    List<SecretSummary> list(Optional<SecretPath> prefix);

    /** Deletes the secret and every version. False if there was none. */
    boolean delete(SecretPath path);
}
