package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.MasterKeyIncident;
import io.github.pedromalex.vault.domain.MasterKeyIncidentRepository;
import io.github.pedromalex.vault.domain.MasterKeyRotation;
import io.github.pedromalex.vault.domain.MasterKeyRotationRepository;
import io.github.pedromalex.vault.domain.NoNewMasterKeyException;
import io.github.pedromalex.vault.domain.SecretIntegrityException;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.ValueCipher;
import java.time.Clock;
import java.util.List;
import java.util.Optional;

/**
 * The response to a master key that may have leaked (T3, ADR-0002). The operator has already promoted a new KEK key
 * and restarted the vault. An admin starts the flow, and a background worker gives every stored version a new data
 * key, encrypts its value again with it and wraps it with the primary, a batch at a time.
 *
 * <p>Every version, not only those still wrapped by the old key: a routine rotation keeps the data keys, so a version
 * it already moved to another KEK key still has the data key the attacker may hold. The cost is proportional to the
 * data, as every live value is decrypted and encrypted again. Each batch records where it stopped, so after a restart
 * the flow goes on from there.
 */
public class RespondToIncident {

    private final MasterKeyIncidentRepository incidents;
    private final MasterKeyRotationRepository rotations;
    private final SecretRepository secrets;
    private final ValueCipher cipher;
    private final DataKeyWrapper wrapper;
    private final AuditTrail audit;
    private final Clock clock;
    private final int batchSize;

    public RespondToIncident(MasterKeyIncidentRepository incidents, MasterKeyRotationRepository rotations,
            SecretRepository secrets, ValueCipher cipher, DataKeyWrapper wrapper, AuditTrail audit, Clock clock,
            int batchSize) {
        if (batchSize < 1) {
            throw new IllegalArgumentException("a batch holds at least one version");
        }
        this.incidents = incidents;
        this.rotations = rotations;
        this.secrets = secrets;
        this.cipher = cipher;
        this.wrapper = wrapper;
        this.audit = audit;
        this.clock = clock;
        this.batchSize = batchSize;
    }

    /**
     * Starts the flow towards the current primary key. While one towards that key still runs, this changes nothing,
     * so a retried request is harmless. A routine rotation still running is closed first: this flow does all it
     * would and more. So is an incident still running towards an older primary, so every start in the audit trail
     * has its end.
     *
     * @throws NoNewMasterKeyException if the keyset holds only its primary: no new key was promoted yet
     */
    public MasterKeyIncidentProgress start(AuthenticatedClient admin) {
        if (wrapper.keyIds().size() < 2) {
            throw new NoNewMasterKeyException();
        }
        // The rotation is locked before the incident, in the same order as a rotation start, so the two never wait
        // on each other.
        rotations.lock().filter(MasterKeyRotation::running).ifPresent(this::closeRotation);
        int primary = wrapper.primaryKeyId();
        Optional<MasterKeyIncident> latest = incidents.lock();
        if (latest.isPresent() && latest.get().runningTowards(primary)) {
            return progress();
        }
        latest.filter(MasterKeyIncident::running).ifPresent(this::finish);
        incidents.clearAffectedPaths();
        incidents.save(MasterKeyIncident.start(admin.id(), primary, clock.instant()));
        audit.record(AuditEvent.masterKey(admin.id(), AuditOperation.START_KEK_INCIDENT));
        return progress();
    }

    public MasterKeyIncidentProgress progress() {
        return new MasterKeyIncidentProgress(incidents.find(), wrapper.primaryKeyId(), incidents.affectedPaths());
    }

    /**
     * Seals the next batch of versions again and records where it stopped; the batch that comes up short finishes
     * the flow.
     *
     * @return true while the flow still has batches to go
     */
    public boolean resealNextBatch() {
        Optional<MasterKeyIncident> latest = incidents.lock();
        if (latest.isEmpty() || !latest.get().runningTowards(wrapper.primaryKeyId())) {
            return false;
        }
        MasterKeyIncident incident = latest.get();
        List<SecretVersion> batch = secrets.findAfter(incident.cursor(), batchSize);
        for (SecretVersion version : batch) {
            // Its path is recorded once, with its first version, even when its versions span two batches.
            if (!incident.lastWentThrough(version.id())) {
                recordAffected(incident, version);
            }
            if (!reseal(version)) {
                incident = incident.skippedOne();
            }
            incident = incident.advancedTo(version.ref());
        }
        if (batch.size() < batchSize) {
            finish(incident);
            return false;
        }
        incidents.save(incident);
        return true;
    }

    /** Listed even if the version no longer opens: its value may have been read with the leaked key all the same. */
    private void recordAffected(MasterKeyIncident incident, SecretVersion version) {
        incidents.addAffectedPath(version.path());
        audit.record(AuditEvent.incidentAffectedPath(incident.startedBy(), version.path()));
    }

    private void closeRotation(MasterKeyRotation rotation) {
        rotations.save(rotation.finishedAt(clock.instant()));
        audit.record(AuditEvent.masterKey(rotation.startedBy(), AuditOperation.FINISH_KEK_ROTATION));
    }

    private void finish(MasterKeyIncident incident) {
        incidents.save(incident.finishedAt(clock.instant()));
        audit.record(AuditEvent.masterKey(incident.startedBy(), AuditOperation.FINISH_KEK_INCIDENT));
    }

    /**
     * @return false if the version could not be opened. It keeps its old data key, and the count of those is shown
     *     to the admin: the wrapped key or the ciphertext may be damaged, or the keyset may no longer hold the
     *     leaked key, which must stay until the flow ends.
     */
    private boolean reseal(SecretVersion version) {
        try (DataKey leaked = wrapper.unwrap(version.wrappedKey(), version.associatedData());
                SensitiveValue value = cipher.decrypt(leaked, version.ciphertext(), version.associatedData());
                DataKey fresh = cipher.newDataKey()) {
            byte[] ciphertext = cipher.encrypt(fresh, value, version.associatedData());
            // False when a writer deleted or replaced the version meanwhile; then there is nothing left to reseal.
            secrets.replaceSealed(version, ciphertext, wrapper.wrap(fresh, version.associatedData()));
            return true;
        } catch (SecretIntegrityException e) {
            return false;
        }
    }
}
