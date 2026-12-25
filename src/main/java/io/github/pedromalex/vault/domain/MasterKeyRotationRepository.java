package io.github.pedromalex.vault.domain;

import java.util.Optional;

/** Keeps the latest master key rotation, so it survives a restart (ADR-0002). */
public interface MasterKeyRotationRepository {

    /**
     * The latest rotation, locked until the transaction ends: two admins starting a rotation, or a start and a
     * batch, never act on it at the same time. Empty if no rotation ever started.
     */
    Optional<MasterKeyRotation> lock();

    /** The latest rotation, without a lock. */
    Optional<MasterKeyRotation> find();

    /** Replaces the latest rotation. */
    void save(MasterKeyRotation rotation);
}
