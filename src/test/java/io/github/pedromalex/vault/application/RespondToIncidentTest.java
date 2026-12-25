package io.github.pedromalex.vault.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import io.github.pedromalex.vault.domain.AuditEntry;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.MasterKeyIncident;
import io.github.pedromalex.vault.domain.MasterKeyIncidentInProgressException;
import io.github.pedromalex.vault.domain.NoNewMasterKeyException;
import io.github.pedromalex.vault.domain.SecretIntegrityException;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.WrappedDataKey;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.assertj.core.groups.Tuple;
import org.junit.jupiter.api.Test;

/**
 * T3, ADR-0002: when the master key may have leaked, every stored version gets a new data key and its value is
 * encrypted again, so the old KEK and the old data keys together open nothing stored anymore. The flow goes on from
 * where it stopped after a restart, and ends with the paths whose owners must change their values at the source.
 */
class RespondToIncidentTest {

    private static final int OLD_KEY = Fakes.Wrapper.KEK_KEY_ID;
    private static final int NEW_KEY = 7;
    private static final int BATCH_SIZE = 2;

    private final AuthenticatedClient admin = Fakes.admin();
    private final AuthenticatedClient owner = Fakes.policies("leak/*");
    private final Fakes.Repository secrets = new Fakes.Repository();
    private final Fakes.Cipher cipher = new Fakes.Cipher();
    private final Fakes.Wrapper wrapper = new Fakes.Wrapper();
    private final Fakes.AuditChain chain = new Fakes.AuditChain();
    private final AuditTrail audit = Fakes.auditTrail(chain);
    private final Fakes.MasterKeyRotations rotations = new Fakes.MasterKeyRotations();
    private final Fakes.MasterKeyIncidents incidents = new Fakes.MasterKeyIncidents();
    private final StoreSecret store = new StoreSecret(secrets, cipher, wrapper, audit);
    private final ReadSecret read = new ReadSecret(secrets, cipher, wrapper, audit);
    private final RespondToIncident incident = incident();
    private final RotateMasterKey rotate = new RotateMasterKey(rotations, new Fakes.RetiredMasterKeys(), incidents,
            secrets, wrapper, audit, Fakes.fixedClock(), BATCH_SIZE, Duration.ofDays(7));

    @Test
    void afterTheFlowTheOldDataKeysOpenNoStoredValue() {
        storeSecrets(3);
        store.store(owner, path(0), SensitiveValue.ofUtf8("value-0-v2"));
        List<SecretVersion> before = allVersions();
        wrapper.primaryKeyId = NEW_KEY;

        incident.start(admin);
        while (incident.resealNextBatch()) {
            // the scheduled worker loops the same way
        }

        List<SecretVersion> after = allVersions();
        assertThat(after).hasSameSizeAs(before).allSatisfy(version ->
                assertThat(version.wrappedKey().kekKeyId()).isEqualTo(NEW_KEY));
        for (SecretVersion old : before) {
            SecretVersion current = after.stream().filter(version -> version.ref().equals(old.ref())).findFirst()
                    .orElseThrow();
            // What an attacker holding the old KEK and an old dump has: the old data key in clear.
            DataKey leaked = wrapper.unwrap(old.wrappedKey(), old.associatedData());
            assertThatThrownBy(() -> cipher.decrypt(leaked, current.ciphertext(), current.associatedData()))
                    .isInstanceOf(SecretIntegrityException.class);
        }
        assertThat(read.read(owner, path(0)).value()).isEqualTo(SensitiveValue.ofUtf8("value-0-v2"));
        assertThat(read.read(owner, path(2)).value()).isEqualTo(value(2));
    }

    @Test
    void theTrailHasTheStartEachAffectedPathOnceAndTheEnd() {
        storeSecrets(3);
        // Three versions of one secret, so a batch of two splits them.
        store.store(owner, path(1), SensitiveValue.ofUtf8("value-1-v2"));
        store.store(owner, path(1), SensitiveValue.ofUtf8("value-1-v3"));
        wrapper.primaryKeyId = NEW_KEY;

        MasterKeyIncidentProgress started = incident.start(admin);
        runToTheEnd(incident);

        assertThat(started.affectedPaths()).isEmpty();
        assertThat(incident.progress().affectedPaths()).containsExactly(path(0), path(1), path(2));
        assertThat(incidentEntries()).first().isEqualTo(tuple(AuditOperation.START_KEK_INCIDENT, null, admin.id()));
        assertThat(incidentEntries()).last().isEqualTo(tuple(AuditOperation.FINISH_KEK_INCIDENT, null, admin.id()));
        assertThat(incidentEntries()).filteredOn(entry -> entry.toList().get(0) == AuditOperation.INCIDENT_AFFECTED_PATH)
                .extracting(entry -> entry.toList().get(1))
                .containsExactlyInAnyOrder(path(0), path(1), path(2));
    }

    @Test
    void afterARestartTheFlowGoesOnFromWhereItStopped() {
        storeSecrets(5);
        wrapper.primaryKeyId = NEW_KEY;
        incident.start(admin);
        incident.resealNextBatch();
        int unwrappedBeforeTheRestart = wrapper.unwrappedKeys.size();

        runToTheEnd(incident());

        // Each version is opened once: nothing done before the restart is done again.
        assertThat(unwrappedBeforeTheRestart).isEqualTo(BATCH_SIZE);
        assertThat(wrapper.unwrappedKeys).hasSize(5);
        assertThat(incident.progress().affectedPaths()).hasSize(5);
        assertThat(incidentEntries()).filteredOn(entry -> entry.toList().get(0) == AuditOperation.INCIDENT_AFFECTED_PATH)
                .hasSize(5);
    }

    @Test
    void aVersionThatNoLongerOpensIsLeftBehindWithoutBlockingTheRestAndItsPathIsStillListed() {
        storeSecrets(4);
        damage(path(1));
        wrapper.primaryKeyId = NEW_KEY;

        incident.start(admin);
        runToTheEnd(incident);

        assertThat(secrets.countVersionsByKekKeyId()).isEqualTo(Map.of(NEW_KEY, 3L, OLD_KEY, 1L));
        assertThat(incident.progress().affectedPaths()).contains(path(1)).hasSize(4);
        assertThat(incident.progress().incident()).hasValueSatisfying(flow -> {
            assertThat(flow.running()).isFalse();
            assertThat(flow.skipped()).isEqualTo(1);
        });
    }

    @Test
    void startingClosesARunningRoutineRotationOnBehalfOfWhoStartedIt() {
        storeSecrets(5);
        wrapper.primaryKeyId = NEW_KEY;
        AuthenticatedClient rotationAdmin = Fakes.admin();
        rotate.start(rotationAdmin);
        rotate.rewrapNextBatch();

        incident.start(admin);

        assertThat(rotations.latest.running()).isFalse();
        assertThat(rotate.rewrapNextBatch()).isFalse();
        assertThat(chain.entries).extracting(entry -> entry.event().operation(), entry -> entry.event().client())
                .containsSubsequence(
                        tuple(AuditOperation.FINISH_KEK_ROTATION, rotationAdmin.id()),
                        tuple(AuditOperation.START_KEK_INCIDENT, admin.id()));
    }

    @Test
    void aRoutineRotationCannotStartWhileTheIncidentRuns() {
        storeSecrets(1);
        wrapper.primaryKeyId = NEW_KEY;
        incident.start(admin);

        assertThatThrownBy(() -> rotate.start(admin)).isInstanceOf(MasterKeyIncidentInProgressException.class);

        runToTheEnd(incident);
        assertThat(rotate.start(admin).rotation()).isPresent();
    }

    @Test
    void startingAgainWhileItRunsChangesNothing() {
        storeSecrets(5);
        wrapper.primaryKeyId = NEW_KEY;
        incident.start(admin);
        incident.resealNextBatch();
        MasterKeyIncident running = incidents.latest;

        incident.start(Fakes.admin());

        assertThat(incidents.latest).isEqualTo(running);
        assertThat(incident.progress().affectedPaths()).hasSize(BATCH_SIZE);
        assertThat(incidentEntries()).filteredOn(entry -> entry.toList().get(0) == AuditOperation.START_KEK_INCIDENT)
                .hasSize(1);
    }

    @Test
    void whenThePrimaryChangesMidwayTheBatchesWaitAndANewStartClosesTheOldFlow() {
        storeSecrets(5);
        wrapper.primaryKeyId = NEW_KEY;
        incident.start(admin);
        incident.resealNextBatch();
        wrapper.primaryKeyId = 99;

        assertThat(incident.resealNextBatch()).isFalse();

        AuthenticatedClient second = Fakes.admin();
        incident.start(second);
        runToTheEnd(incident);
        assertThat(secrets.countVersionsByKekKeyId()).isEqualTo(Map.of(99, 5L));
        assertThat(incidentEntries()).filteredOn(entry -> entry.toList().get(0) != AuditOperation.INCIDENT_AFFECTED_PATH)
                .containsExactly(
                        tuple(AuditOperation.START_KEK_INCIDENT, null, admin.id()),
                        tuple(AuditOperation.FINISH_KEK_INCIDENT, null, admin.id()),
                        tuple(AuditOperation.START_KEK_INCIDENT, null, second.id()),
                        tuple(AuditOperation.FINISH_KEK_INCIDENT, null, second.id()));
    }

    @Test
    void versionsARoutineRotationAlreadyMovedToTheNewKeyStillGetANewDataKey() {
        storeSecrets(3);
        List<SecretVersion> before = allVersions();
        wrapper.primaryKeyId = NEW_KEY;
        rotate.start(admin);
        while (rotate.rewrapNextBatch()) {
            // the routine rotation ends first: new KEK key, same data keys
        }

        incident.start(admin);
        runToTheEnd(incident);

        for (SecretVersion old : before) {
            SecretVersion current = secrets.latest(old.path());
            DataKey leaked = wrapper.unwrap(old.wrappedKey(), old.associatedData());
            assertThatThrownBy(() -> cipher.decrypt(leaked, current.ciphertext(), current.associatedData()))
                    .isInstanceOf(SecretIntegrityException.class);
        }
        assertThat(incident.progress().affectedPaths()).hasSize(3);
    }

    @Test
    void itCannotStartBeforeTheOperatorPromotedANewKey() {
        storeSecrets(1);

        assertThatThrownBy(() -> incident.start(admin)).isInstanceOf(NoNewMasterKeyException.class);

        assertThat(incident.progress().incident()).isEmpty();
        assertThat(incidentEntries()).isEmpty();
    }

    private void runToTheEnd(RespondToIncident flow) {
        while (flow.resealNextBatch()) {
            // the scheduled worker loops the same way
        }
    }

    /** Replaces the wrapped data key with bytes that unwrap under no key, as tampering or corruption would. */
    private void damage(SecretPath path) {
        SecretVersion stored = secrets.latest(path);
        secrets.replace(new SecretVersion(stored.id(), stored.path(), stored.version(), stored.ciphertext(),
                new WrappedDataKey(new byte[] {1, 2, 3}, OLD_KEY)));
    }

    private List<Tuple> incidentEntries() {
        return chain.entries.stream()
                .map(AuditEntry::event)
                .filter(event -> event.operation().name().contains("INCIDENT"))
                .map(event -> tuple(event.operation(), event.path().orElse(null), event.client()))
                .toList();
    }

    private RespondToIncident incident() {
        return new RespondToIncident(incidents, rotations, secrets, cipher, wrapper, audit, Fakes.fixedClock(),
                BATCH_SIZE);
    }

    private List<SecretVersion> allVersions() {
        return secrets.versions.values().stream().flatMap(all -> all.values().stream()).toList();
    }

    private void storeSecrets(int count) {
        for (int i = 0; i < count; i++) {
            store.store(owner, path(i), value(i));
        }
    }

    private static SecretPath path(int i) {
        return SecretPath.of("leak/key" + i);
    }

    private static SensitiveValue value(int i) {
        return SensitiveValue.ofUtf8("value-" + i);
    }
}
