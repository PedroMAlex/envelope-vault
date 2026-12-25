package io.github.pedromalex.vault.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import io.github.pedromalex.vault.domain.AuditEntry;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.MasterKeyRotation;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.WrappedDataKey;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * T3, ADR-0002: a routine rotation wraps every data key again with the primary KEK key, a batch at a time, without
 * touching any ciphertext, and goes on from where it stopped after a restart. Its start and its end enter the audit
 * trail.
 */
class RotateMasterKeyTest {

    private static final int OLD_KEY = Fakes.Wrapper.KEK_KEY_ID;
    private static final int NEW_KEY = 7;
    private static final int BATCH_SIZE = 2;

    private final AuthenticatedClient admin = Fakes.admin();
    private final AuthenticatedClient owner = Fakes.policies("rotation/*");
    private final Fakes.Repository secrets = new Fakes.Repository();
    private final Fakes.Cipher cipher = new Fakes.Cipher();
    private final Fakes.Wrapper wrapper = new Fakes.Wrapper();
    private final Fakes.AuditChain chain = new Fakes.AuditChain();
    private final AuditTrail audit = Fakes.auditTrail(chain);
    private final Fakes.MasterKeyRotations rotations = new Fakes.MasterKeyRotations();
    private final Fakes.RetiredMasterKeys retiredKeys = new Fakes.RetiredMasterKeys();
    private final StoreSecret store = new StoreSecret(secrets, cipher, wrapper, audit);
    private final ReadSecret read = new ReadSecret(secrets, cipher, wrapper, audit);
    private final RotateMasterKey rotate = rotation();

    @Test
    void startingRecordsTheAdminAndTargetsThePrimaryKey() {
        storeSecrets(3);
        wrapper.primaryKeyId = NEW_KEY;

        MasterKeyRotationProgress progress = rotate.start(admin);

        assertThat(progress.rotation()).hasValueSatisfying(rotation -> {
            assertThat(rotation.targetKeyId()).isEqualTo(NEW_KEY);
            assertThat(rotation.startedBy()).isEqualTo(admin.id());
            assertThat(rotation.running()).isTrue();
        });
        assertThat(progress.remaining()).isEqualTo(3);
        assertThat(chain.entries.getLast().event().operation()).isEqualTo(AuditOperation.START_KEK_ROTATION);
        assertThat(chain.entries.getLast().event().client()).isEqualTo(admin.id());
    }

    @Test
    void batchesWrapEveryDataKeyAgainWithoutTouchingTheCiphertexts() {
        storeSecrets(5);
        Map<SecretPath, String> ciphertexts = ciphertexts();
        wrapper.primaryKeyId = NEW_KEY;
        rotate.start(admin);

        assertThat(rotate.rewrapNextBatch()).isTrue();
        assertThat(rotate.rewrapNextBatch()).isTrue();
        assertThat(rotate.rewrapNextBatch()).isFalse();

        assertThat(secrets.countVersionsByKekKeyId()).isEqualTo(Map.of(NEW_KEY, 5L));
        assertThat(ciphertexts()).isEqualTo(ciphertexts);
        for (int i = 0; i < 5; i++) {
            assertThat(read.read(owner, path(i)).value()).isEqualTo(value(i));
        }
        assertThat(rotate.progress().remaining()).isZero();
        assertThat(rotate.progress().rotation()).hasValueSatisfying(rotation ->
                assertThat(rotation.running()).isFalse());
    }

    @Test
    void theEndIsRecordedOnceOnBehalfOfTheAdminWhoStartedIt() {
        storeSecrets(3);
        wrapper.primaryKeyId = NEW_KEY;
        rotate.start(admin);

        while (rotate.rewrapNextBatch()) {
            // the scheduled worker loops the same way
        }
        rotate.rewrapNextBatch();

        assertThat(rotationEntries()).extracting(entry -> entry.event().operation(), entry -> entry.event().client())
                .containsExactly(
                        tuple(AuditOperation.START_KEK_ROTATION, admin.id()),
                        tuple(AuditOperation.FINISH_KEK_ROTATION, admin.id()));
    }

    @Test
    void afterARestartTheRotationGoesOnFromWhereItStopped() {
        storeSecrets(5);
        wrapper.primaryKeyId = NEW_KEY;
        rotate.start(admin);
        rotate.rewrapNextBatch();
        int unwrappedBeforeTheRestart = wrapper.unwrappedKeys.size();

        RotateMasterKey restarted = rotation();
        while (restarted.rewrapNextBatch()) {
            // the worker of the restarted vault
        }

        // Each version is unwrapped once: nothing done before the restart is done again.
        assertThat(unwrappedBeforeTheRestart).isEqualTo(BATCH_SIZE);
        assertThat(wrapper.unwrappedKeys).hasSize(5);
        assertThat(secrets.countVersionsByKekKeyId()).isEqualTo(Map.of(NEW_KEY, 5L));
        assertThat(rotationEntries()).hasSize(2);
    }

    @Test
    void aDataKeyThatNoLongerUnwrapsIsLeftBehindWithoutBlockingTheRest() {
        storeSecrets(5);
        damage(path(2));
        wrapper.primaryKeyId = NEW_KEY;
        rotate.start(admin);

        while (rotate.rewrapNextBatch()) {
            // the scheduled worker loops the same way
        }

        assertThat(secrets.countVersionsByKekKeyId()).isEqualTo(Map.of(NEW_KEY, 4L, OLD_KEY, 1L));
        assertThat(rotate.progress().remaining()).isEqualTo(1);
        assertThat(rotate.progress().rotation()).hasValueSatisfying(rotation ->
                assertThat(rotation.running()).isFalse());
    }

    @Test
    void aFullBatchOfDataKeysThatNoLongerUnwrapIsPassedByAndNotTriedAgain() {
        storeSecrets(5);
        damage(path(0));
        damage(path(1));
        wrapper.primaryKeyId = NEW_KEY;
        rotate.start(admin);

        int batches = 0;
        while (batches < 10 && rotate.rewrapNextBatch()) {
            batches++;
        }

        assertThat(rotate.progress().rotation()).hasValueSatisfying(rotation ->
                assertThat(rotation.running()).isFalse());
        assertThat(secrets.countVersionsByKekKeyId()).isEqualTo(Map.of(NEW_KEY, 3L, OLD_KEY, 2L));
    }

    @Test
    void startingAgainWhileItRunsChangesNothing() {
        storeSecrets(5);
        wrapper.primaryKeyId = NEW_KEY;
        rotate.start(admin);
        rotate.rewrapNextBatch();
        MasterKeyRotation running = rotations.latest;

        rotate.start(Fakes.admin());

        assertThat(rotations.latest).isEqualTo(running);
        assertThat(rotationEntries()).hasSize(1);
    }

    @Test
    void withEveryDataKeyAlreadyOnThePrimaryTheFirstBatchFinishesTheRotation() {
        storeSecrets(2);
        rotate.start(admin);

        assertThat(rotate.rewrapNextBatch()).isFalse();

        assertThat(rotationEntries()).extracting(entry -> entry.event().operation())
                .containsExactly(AuditOperation.START_KEK_ROTATION, AuditOperation.FINISH_KEK_ROTATION);
        assertThat(secrets.countVersionsByKekKeyId()).isEqualTo(Map.of(OLD_KEY, 2L));
    }

    @Test
    void aFinishedRotationCanBeStartedAgain() {
        storeSecrets(1);
        rotate.start(admin);
        rotate.rewrapNextBatch();
        wrapper.primaryKeyId = NEW_KEY;

        rotate.start(admin);
        while (rotate.rewrapNextBatch()) {
            // the scheduled worker loops the same way
        }

        assertThat(rotationEntries()).hasSize(4);
        assertThat(secrets.countVersionsByKekKeyId()).isEqualTo(Map.of(NEW_KEY, 1L));
    }

    @Test
    void whenThePrimaryChangesMidwayTheBatchesWaitForANewStart() {
        storeSecrets(5);
        wrapper.primaryKeyId = NEW_KEY;
        rotate.start(admin);
        rotate.rewrapNextBatch();
        // The operator promotes yet another key and restarts the vault before the rotation ends.
        wrapper.primaryKeyId = 99;

        assertThat(rotate.rewrapNextBatch()).isFalse();
        assertThat(secrets.countVersionsByKekKeyId()).isEqualTo(Map.of(NEW_KEY, 2L, OLD_KEY, 3L));

        AuthenticatedClient second = Fakes.admin();
        rotate.start(second);
        while (rotate.rewrapNextBatch()) {
            // the scheduled worker loops the same way
        }
        assertThat(secrets.countVersionsByKekKeyId()).isEqualTo(Map.of(99, 5L));
        // The superseded rotation is closed on behalf of whoever started it, so no start is left without an end.
        assertThat(rotationEntries()).extracting(entry -> entry.event().operation(), entry -> entry.event().client())
                .containsExactly(
                        tuple(AuditOperation.START_KEK_ROTATION, admin.id()),
                        tuple(AuditOperation.FINISH_KEK_ROTATION, admin.id()),
                        tuple(AuditOperation.START_KEK_ROTATION, second.id()),
                        tuple(AuditOperation.FINISH_KEK_ROTATION, second.id()));
    }

    @Test
    void withoutARotationThereIsNothingToDo() {
        storeSecrets(2);
        wrapper.primaryKeyId = NEW_KEY;

        assertThat(rotate.rewrapNextBatch()).isFalse();
        assertThat(rotate.progress().rotation()).isEmpty();
        assertThat(rotate.progress().remaining()).isEqualTo(2);
        assertThat(secrets.countVersionsByKekKeyId()).isEqualTo(Map.of(OLD_KEY, 2L));
    }

    private RotateMasterKey rotation() {
        return new RotateMasterKey(rotations, retiredKeys, new Fakes.MasterKeyIncidents(), secrets, wrapper, audit, Fakes.fixedClock(),
                BATCH_SIZE, java.time.Duration.ofDays(7));
    }

    private void storeSecrets(int count) {
        for (int i = 0; i < count; i++) {
            store.store(owner, path(i), value(i));
        }
    }

    /** Replaces the wrapped data key with bytes that unwrap under no key, as tampering or corruption would. */
    private void damage(SecretPath path) {
        SecretVersion stored = secrets.latest(path);
        secrets.replace(new SecretVersion(stored.id(), stored.path(), stored.version(), stored.ciphertext(),
                new WrappedDataKey(new byte[] {1, 2, 3}, OLD_KEY)));
    }

    private static SecretPath path(int i) {
        return SecretPath.of("rotation/key" + i);
    }

    private static SensitiveValue value(int i) {
        return SensitiveValue.ofUtf8("value-" + i);
    }

    private Map<SecretPath, String> ciphertexts() {
        return secrets.versions.keySet().stream().collect(Collectors.toMap(path -> path,
                path -> HexFormat.of().formatHex(secrets.latest(path).ciphertext())));
    }

    private List<AuditEntry> rotationEntries() {
        return chain.entries.stream()
                .filter(entry -> entry.event().operation() == AuditOperation.START_KEK_ROTATION
                        || entry.event().operation() == AuditOperation.FINISH_KEK_ROTATION)
                .toList();
    }
}
