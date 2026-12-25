package io.github.pedromalex.vault.domain;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * The response to a master key that may have leaked (T3, ADR-0002). Wrapping the data keys again would not help:
 * whoever holds the old KEK and a database dump already has them in clear. So every stored version gets a new data
 * key, its value is encrypted again, and the new key is wrapped by the target KEK key, a batch at a time. The cursor
 * is the last version a batch went through, so after a restart the flow goes on from there.
 *
 * @param startedBy   the admin who started it; the end is recorded in the audit trail on their behalf
 * @param targetKeyId the KEK key every new data key is wrapped by: the primary when the flow started
 * @param cursor      the last version already gone through, in the order of the batches; empty before the first
 * @param finishedAt  when the last batch ran; empty while the flow runs
 * @param skipped     versions that could not be opened, so they keep their old data key. Zero is the only good end:
 *                    any other count means a damaged row, or a keyset that no longer holds the leaked key
 */
public record MasterKeyIncident(ClientId startedBy, int targetKeyId, Instant startedAt,
        Optional<SecretVersionRef> cursor, Optional<Instant> finishedAt, int skipped) {

    public MasterKeyIncident {
        Objects.requireNonNull(startedBy, "startedBy");
        Objects.requireNonNull(startedAt, "startedAt");
        Objects.requireNonNull(cursor, "cursor");
        Objects.requireNonNull(finishedAt, "finishedAt");
        if (skipped < 0) {
            throw new IllegalArgumentException("skipped cannot be negative");
        }
    }

    public static MasterKeyIncident start(ClientId admin, int targetKeyId, Instant now) {
        return new MasterKeyIncident(admin, targetKeyId, now, Optional.empty(), Optional.empty(), 0);
    }

    public boolean running() {
        return finishedAt.isEmpty();
    }

    /** Still running, and towards the key that wraps new data keys now; otherwise its batches must not run. */
    public boolean runningTowards(int primaryKeyId) {
        return running() && targetKeyId == primaryKeyId;
    }

    /** Whether the last version gone through belongs to this secret: its versions come one after the other. */
    public boolean lastWentThrough(SecretId secret) {
        return cursor.isPresent() && cursor.get().secretId().equals(secret);
    }

    public MasterKeyIncident advancedTo(SecretVersionRef last) {
        return new MasterKeyIncident(startedBy, targetKeyId, startedAt, Optional.of(last), finishedAt, skipped);
    }

    public MasterKeyIncident skippedOne() {
        return new MasterKeyIncident(startedBy, targetKeyId, startedAt, cursor, finishedAt, skipped + 1);
    }

    public MasterKeyIncident finishedAt(Instant now) {
        return new MasterKeyIncident(startedBy, targetKeyId, startedAt, cursor, Optional.of(now), skipped);
    }
}
