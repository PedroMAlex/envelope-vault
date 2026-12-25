package io.github.pedromalex.vault.domain;

import java.util.List;
import java.util.Map;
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

    /**
     * Up to {@code limit} versions whose data key is wrapped by a KEK key other than {@code keyId}, in a fixed
     * order (secret id, then version), starting after {@code after}. What a master key rotation walks through.
     */
    List<SecretVersion> findWrappedByOtherKeys(int keyId, Optional<SecretVersionRef> after, int limit);

    /**
     * Up to {@code limit} versions, whatever key wraps them, in the same fixed order, starting after {@code after}.
     * What the response to a leaked master key walks through.
     */
    List<SecretVersion> findAfter(Optional<SecretVersionRef> after, int limit);

    /**
     * Swaps the ciphertext and the wrapped data key of a version together, as a new data key needs both. False,
     * changing nothing, if the version is gone or no longer holds the wrapped key it was read with.
     */
    boolean replaceSealed(SecretVersion version, byte[] ciphertext, WrappedDataKey wrapped);

    /**
     * Swaps the wrapped data key of a version and leaves its ciphertext alone. False, changing nothing, if the
     * version is gone or no longer holds the wrapped key it was read with.
     */
    boolean replaceWrappedKey(SecretVersion version, WrappedDataKey rewrapped);

    /** How many stored versions each KEK key wraps the data key of. */
    Map<Integer, Long> countVersionsByKekKeyId();
}
