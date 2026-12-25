package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.MasterKeyRotation;
import io.github.pedromalex.vault.domain.MasterKeyRotationRepository;
import io.github.pedromalex.vault.domain.SecretIntegrityException;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretVersion;
import java.time.Clock;
import java.util.List;
import java.util.Optional;

/**
 * Routine rotation of the master key (T3, ADR-0002). The operator has already added a new KEK key, promoted it to
 * primary and restarted the vault, so new data keys are wrapped by it. An admin then starts the rotation, and a
 * background worker wraps every older data key again with the primary, a batch at a time.
 *
 * <p>Only the wrapped data keys change: the data keys themselves and every ciphertext stay as they are, which is why
 * this is cheap and why it is no answer to a leaked KEK (that is the incident flow). Reads keep working throughout,
 * because the keyset holds the old key and the new one. Each batch records where it stopped, so after a restart the
 * rotation goes on from there. Its start and its end enter the audit trail.
 */
public class RotateMasterKey {

    private final MasterKeyRotationRepository rotations;
    private final SecretRepository secrets;
    private final DataKeyWrapper wrapper;
    private final AuditTrail audit;
    private final Clock clock;
    private final int batchSize;

    public RotateMasterKey(MasterKeyRotationRepository rotations, SecretRepository secrets, DataKeyWrapper wrapper,
            AuditTrail audit, Clock clock, int batchSize) {
        if (batchSize < 1) {
            throw new IllegalArgumentException("a batch holds at least one version");
        }
        this.rotations = rotations;
        this.secrets = secrets;
        this.wrapper = wrapper;
        this.audit = audit;
        this.clock = clock;
        this.batchSize = batchSize;
    }

    /**
     * Starts a rotation towards the current primary key. While one towards that key still runs, this changes nothing,
     * so a retried request is harmless. One still running towards an older primary is closed first, so every start in
     * the audit trail has its end.
     */
    public MasterKeyRotationProgress start(AuthenticatedClient admin) {
        int primary = wrapper.primaryKeyId();
        Optional<MasterKeyRotation> latest = rotations.lock();
        if (latest.isPresent() && latest.get().runningTowards(primary)) {
            return progress();
        }
        latest.filter(MasterKeyRotation::running).ifPresent(this::finish);
        rotations.save(MasterKeyRotation.start(admin.id(), primary, clock.instant()));
        audit.record(AuditEvent.masterKey(admin.id(), AuditOperation.START_KEK_ROTATION));
        return progress();
    }

    public MasterKeyRotationProgress progress() {
        return new MasterKeyRotationProgress(rotations.find(), wrapper.primaryKeyId(),
                secrets.countVersionsByKekKeyId());
    }

    /**
     * Wraps the next batch of data keys again and records where it stopped; the batch that comes up short finishes
     * the rotation. A data key that no longer unwraps is left as it is, so one damaged row cannot hold the rotation
     * back forever; it shows up as remaining.
     *
     * @return true while the rotation still has batches to go
     */
    public boolean rewrapNextBatch() {
        Optional<MasterKeyRotation> latest = rotations.lock();
        // A rotation towards a key that is no longer the primary would wrap towards the wrong key: it waits for an
        // admin to start one towards the new primary.
        if (latest.isEmpty() || !latest.get().runningTowards(wrapper.primaryKeyId())) {
            return false;
        }
        MasterKeyRotation rotation = latest.get();
        List<SecretVersion> batch = secrets.findWrappedByOtherKeys(rotation.targetKeyId(), rotation.cursor(),
                batchSize);
        for (SecretVersion version : batch) {
            rewrap(version);
        }
        if (!batch.isEmpty()) {
            rotation = rotation.advancedTo(batch.getLast().ref());
        }
        if (batch.size() < batchSize) {
            finish(rotation);
            return false;
        }
        rotations.save(rotation);
        return true;
    }

    private void finish(MasterKeyRotation rotation) {
        rotations.save(rotation.finishedAt(clock.instant()));
        audit.record(AuditEvent.masterKey(rotation.startedBy(), AuditOperation.FINISH_KEK_ROTATION));
    }

    private void rewrap(SecretVersion version) {
        try (DataKey key = wrapper.unwrap(version.wrappedKey(), version.associatedData())) {
            // False when a writer deleted or replaced the version meanwhile; then there is nothing left to rewrap.
            secrets.replaceWrappedKey(version, wrapper.wrap(key, version.associatedData()));
        } catch (SecretIntegrityException e) {
            // Left on its old key on purpose; progress reports it as remaining.
        }
    }
}
