package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.MasterKeyRotation;
import io.github.pedromalex.vault.domain.RetiredMasterKey;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Where the master key rotation stands, as an admin follows it (ADR-0002).
 *
 * @param rotation        the latest rotation; empty if none ever started
 * @param primaryKeyId    the KEK key new data keys are wrapped by
 * @param versionsByKeyId how many stored versions each KEK key wraps the data key of
 * @param retiredKeys     the KEK keys rotations moved away from, in key id order, destroyed ones included
 * @param asOf            when this was read: the stage of each retired key depends on it
 */
public record MasterKeyRotationProgress(Optional<MasterKeyRotation> rotation, int primaryKeyId,
        Map<Integer, Long> versionsByKeyId, List<RetiredMasterKey> retiredKeys, Instant asOf) {

    public MasterKeyRotationProgress {
        Objects.requireNonNull(rotation, "rotation");
        versionsByKeyId = Map.copyOf(versionsByKeyId);
        retiredKeys = List.copyOf(retiredKeys);
        Objects.requireNonNull(asOf, "asOf");
    }

    /** Where the retired key stands now, given whether any version still references it. */
    public RetiredMasterKey.Stage stageOf(RetiredMasterKey key) {
        return key.stage(asOf, versionsByKeyId.getOrDefault(key.keyId(), 0L) > 0);
    }

    /**
     * Versions whose data key is still wrapped by a key other than the primary. Once a rotation finished, any left
     * failed to unwrap and keep their old key referenced.
     */
    public long remaining() {
        return versionsByKeyId.entrySet().stream()
                .filter(entry -> entry.getKey() != primaryKeyId)
                .mapToLong(Map.Entry::getValue)
                .sum();
    }
}
