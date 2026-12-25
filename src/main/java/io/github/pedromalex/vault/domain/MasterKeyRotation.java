package io.github.pedromalex.vault.domain;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * A routine rotation of the master key (T3, ADR-0002): every data key wrapped by another KEK key is wrapped again
 * by the target key, a batch at a time. The cursor is the last version a batch went through, so after a restart
 * the rotation goes on from there instead of starting over.
 *
 * @param startedBy   the admin who started it; the end is recorded in the audit trail on their behalf
 * @param targetKeyId the KEK key every data key ends up wrapped by: the primary when the rotation started
 * @param cursor      the last version already gone through, in the order of the batches; empty before the first
 * @param finishedAt  when the last batch ran; empty while the rotation runs
 */
public record MasterKeyRotation(ClientId startedBy, int targetKeyId, Instant startedAt,
        Optional<SecretVersionRef> cursor, Optional<Instant> finishedAt) {

    public MasterKeyRotation {
        Objects.requireNonNull(startedBy, "startedBy");
        Objects.requireNonNull(startedAt, "startedAt");
        Objects.requireNonNull(cursor, "cursor");
        Objects.requireNonNull(finishedAt, "finishedAt");
    }

    public static MasterKeyRotation start(ClientId admin, int targetKeyId, Instant now) {
        return new MasterKeyRotation(admin, targetKeyId, now, Optional.empty(), Optional.empty());
    }

    public boolean running() {
        return finishedAt.isEmpty();
    }

    /** Still running, and towards the key that wraps new data keys now; otherwise its batches must not run. */
    public boolean runningTowards(int primaryKeyId) {
        return running() && targetKeyId == primaryKeyId;
    }

    public MasterKeyRotation advancedTo(SecretVersionRef last) {
        return new MasterKeyRotation(startedBy, targetKeyId, startedAt, Optional.of(last), finishedAt);
    }

    public MasterKeyRotation finishedAt(Instant now) {
        return new MasterKeyRotation(startedBy, targetKeyId, startedAt, cursor, Optional.of(now));
    }
}
