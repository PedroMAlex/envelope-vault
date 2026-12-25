package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.MasterKeyIncident;
import io.github.pedromalex.vault.domain.MasterKeyIncidentInProgressException;
import io.github.pedromalex.vault.domain.MasterKeyIncidentRepository;
import io.github.pedromalex.vault.domain.MasterKeyRotation;
import io.github.pedromalex.vault.domain.MasterKeyRotationRepository;
import io.github.pedromalex.vault.domain.RetiredMasterKey;
import io.github.pedromalex.vault.domain.RetiredMasterKeyRepository;
import io.github.pedromalex.vault.domain.SecretIntegrityException;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretVersion;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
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
 *
 * <p>Then the keys it moved away from leave the keyset. Each is disabled once no stored version references it, and
 * its destruction is allowed a grace period later, so a recent backup stays readable for a while. The vault never
 * writes the keyset: the operator removes the key with a script, and the vault records the destruction when it
 * starts without it. Disabling and destroying enter the audit trail too.
 */
public class RotateMasterKey {

    private final MasterKeyRotationRepository rotations;
    private final RetiredMasterKeyRepository retiredKeys;
    private final MasterKeyIncidentRepository incidents;
    private final SecretRepository secrets;
    private final DataKeyWrapper wrapper;
    private final AuditTrail audit;
    private final Clock clock;
    private final int batchSize;
    private final Duration destructionGrace;

    public RotateMasterKey(MasterKeyRotationRepository rotations, RetiredMasterKeyRepository retiredKeys,
            MasterKeyIncidentRepository incidents, SecretRepository secrets, DataKeyWrapper wrapper, AuditTrail audit, Clock clock, int batchSize,
            Duration destructionGrace) {
        if (batchSize < 1) {
            throw new IllegalArgumentException("a batch holds at least one version");
        }
        if (destructionGrace.isNegative()) {
            throw new IllegalArgumentException("the destruction grace cannot be negative");
        }
        this.rotations = rotations;
        this.retiredKeys = retiredKeys;
        this.incidents = incidents;
        this.secrets = secrets;
        this.wrapper = wrapper;
        this.audit = audit;
        this.clock = clock;
        this.batchSize = batchSize;
        this.destructionGrace = destructionGrace;
    }

    /**
     * Starts a rotation towards the current primary key. While one towards that key still runs, this changes nothing,
     * so a retried request is harmless. One still running towards an older primary is closed first, so every start in
     * the audit trail has its end. Every key that still wraps data keys starts its way out; the new primary, if an
     * earlier rotation had retired it, is kept.
     *
     * @throws MasterKeyIncidentInProgressException while the response to a leaked master key runs
     */
    public MasterKeyRotationProgress start(AuthenticatedClient admin) {
        int primary = wrapper.primaryKeyId();
        Optional<MasterKeyRotation> latest = rotations.lock();
        if (incidents.find().filter(MasterKeyIncident::running).isPresent()) {
            throw new MasterKeyIncidentInProgressException();
        }
        if (latest.isPresent() && latest.get().runningTowards(primary)) {
            return progress();
        }
        latest.filter(MasterKeyRotation::running).ifPresent(this::finish);
        rotations.save(MasterKeyRotation.start(admin.id(), primary, clock.instant()));
        audit.record(AuditEvent.masterKey(admin.id(), AuditOperation.START_KEK_ROTATION));
        retire(admin, primary);
        return progress();
    }

    public MasterKeyRotationProgress progress() {
        return new MasterKeyRotationProgress(rotations.find(), wrapper.primaryKeyId(),
                secrets.countVersionsByKekKeyId(), retiredKeys.findAll(), clock.instant());
    }

    /**
     * Disables every retired key no stored version references anymore, and starts its grace period. A key still
     * referenced, even by a single version that failed to unwrap, stays enabled.
     */
    public void disableUnreferencedKeys() {
        // The worker calls this on every poll; counting every version is only worth it while a key waits.
        if (retiredKeys.findAll().stream().noneMatch(this::waitingToBeDisabled)) {
            return;
        }
        rotations.lock();
        Map<Integer, Long> versionsByKeyId = secrets.countVersionsByKekKeyId();
        for (RetiredMasterKey key : retiredKeys.findAll()) {
            if (!waitingToBeDisabled(key)) {
                continue;
            }
            if (versionsByKeyId.getOrDefault(key.keyId(), 0L) > 0) {
                continue;
            }
            retiredKeys.save(key.disable(clock.instant(), destructionGrace));
            wrapper.disable(key.keyId());
            audit.record(AuditEvent.masterKey(key.retiredBy(), AuditOperation.DISABLE_KEK_KEY));
        }
    }

    private boolean waitingToBeDisabled(RetiredMasterKey key) {
        boolean done = key.disabled() || key.destroyed();
        return !done && key.keyId() != wrapper.primaryKeyId();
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

    /**
     * Brings the retired keys in line with the keyset the vault just loaded, once per start. The file still holds a
     * disabled key as enabled, so it is disabled again. A key the keyset no longer holds was destroyed by the
     * operator, and that is recorded, even if it happened before the grace ended: the record must say what was done.
     * A key the operator made the primary again is no longer on its way out, and a disabled key versions reference
     * again, as after a backup was restored, goes back to waiting instead of being disabled.
     */
    public void reconcileWithKeyset() {
        rotations.lock();
        Map<Integer, Long> versionsByKeyId = secrets.countVersionsByKekKeyId();
        for (RetiredMasterKey key : retiredKeys.findAll()) {
            if (key.destroyed()) {
                continue;
            }
            if (key.keyId() == wrapper.primaryKeyId()) {
                retiredKeys.delete(key.keyId());
            } else if (!wrapper.keyIds().contains(key.keyId())) {
                retiredKeys.save(key.markDestroyed(clock.instant()));
                audit.record(AuditEvent.masterKey(key.retiredBy(), AuditOperation.DESTROY_KEK_KEY));
            } else if (key.disabled() && versionsByKeyId.getOrDefault(key.keyId(), 0L) > 0) {
                retiredKeys.save(key.backToRetiring());
            } else if (key.disabled()) {
                wrapper.disable(key.keyId());
            }
        }
    }

    private void retire(AuthenticatedClient admin, int primary) {
        Map<Integer, RetiredMasterKey> known = new HashMap<>();
        retiredKeys.findAll().forEach(key -> known.put(key.keyId(), key));
        if (known.containsKey(primary)) {
            retiredKeys.delete(primary);
        }
        // Only keys that still wrap data keys: one the operator added for the next rotation wraps none yet.
        Map<Integer, Long> versionsByKeyId = secrets.countVersionsByKekKeyId();
        for (int keyId : wrapper.keyIds()) {
            boolean wrapsDataKeys = versionsByKeyId.getOrDefault(keyId, 0L) > 0;
            if (keyId != primary && wrapsDataKeys && !known.containsKey(keyId)) {
                retiredKeys.save(RetiredMasterKey.retiring(keyId, admin.id()));
            }
        }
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
