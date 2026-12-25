package io.github.pedromalex.vault.domain;

import java.util.List;
import java.util.Optional;

/**
 * Keeps the latest master key incident and the secret paths it affected, so both survive a restart (ADR-0002).
 * Paths are no secret values; they tell the owners which values to change at the source.
 */
public interface MasterKeyIncidentRepository {

    /** The latest incident, locked until the transaction ends. Empty if none ever started. */
    Optional<MasterKeyIncident> lock();

    /** The latest incident, without a lock. */
    Optional<MasterKeyIncident> find();

    /** Replaces the latest incident. */
    void save(MasterKeyIncident incident);

    /** Adds a path to those the latest incident affected; adding it again changes nothing. */
    void addAffectedPath(SecretPath path);

    /** The paths the latest incident affected, sorted. */
    List<SecretPath> affectedPaths();

    /** Forgets the paths of an earlier incident, when a new one starts. */
    void clearAffectedPaths();
}
