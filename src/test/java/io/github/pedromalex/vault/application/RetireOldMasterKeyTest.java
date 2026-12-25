package io.github.pedromalex.vault.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import io.github.pedromalex.vault.domain.AuditEntry;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.RetiredMasterKey;
import io.github.pedromalex.vault.domain.RetiredMasterKey.Stage;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.WrappedDataKey;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * T3, ADR-0002: once no stored version references the KEK key a rotation moved away from, the vault disables it,
 * and allows its destruction only after the grace period. The vault never writes the keyset, so the operator removes
 * the key, and the vault records the destruction when it starts without it. Both steps enter the audit trail.
 */
class RetireOldMasterKeyTest {

    private static final int OLD_KEY = Fakes.Wrapper.KEK_KEY_ID;
    private static final int NEW_KEY = 7;
    private static final Duration GRACE = Duration.ofDays(7);

    private final AuthenticatedClient admin = Fakes.admin();
    private final AuthenticatedClient owner = Fakes.policies("retire/*");
    private final Fakes.Repository secrets = new Fakes.Repository();
    private final Fakes.Cipher cipher = new Fakes.Cipher();
    private final Fakes.Wrapper wrapper = new Fakes.Wrapper();
    private final Fakes.AuditChain chain = new Fakes.AuditChain();
    private final AuditTrail audit = Fakes.auditTrail(chain);
    private final Fakes.MasterKeyRotations rotations = new Fakes.MasterKeyRotations();
    private final Fakes.RetiredMasterKeys retiredKeys = new Fakes.RetiredMasterKeys();
    private final Fakes.MutableClock clock = new Fakes.MutableClock();
    private final StoreSecret store = new StoreSecret(secrets, cipher, wrapper, audit);
    private final ReadSecret read = new ReadSecret(secrets, cipher, wrapper, audit);
    private final RotateMasterKey rotate = rotation();

    @Test
    void theOldKeyIsDisabledOnceNoVersionReferencesItAnymore() {
        storeSecrets(3);
        promoteNewKeyAndRotate();
        clock.advance(Duration.ofMinutes(5));

        rotate.disableUnreferencedKeys();

        RetiredMasterKey old = retired(OLD_KEY);
        assertThat(old.disabledAt()).contains(clock.instant());
        assertThat(stage(OLD_KEY)).isEqualTo(Stage.DISABLED);
        assertThat(retirementEntries()).containsExactly(tuple(AuditOperation.DISABLE_KEK_KEY, admin.id()));
        assertThat(wrapper.disabledKeyIds).containsExactly(OLD_KEY);
    }

    @Test
    void itsDestructionIsAllowedOnlyOnceTheGraceHasPassed() {
        storeSecrets(1);
        promoteNewKeyAndRotate();
        rotate.disableUnreferencedKeys();

        clock.advance(GRACE.minusSeconds(1));
        assertThat(stage(OLD_KEY)).isEqualTo(Stage.DISABLED);

        clock.advance(Duration.ofSeconds(1));
        assertThat(stage(OLD_KEY)).isEqualTo(Stage.DESTROYABLE);
        assertThat(rotate.progress().asOf()).isEqualTo(clock.instant());
    }

    @Test
    void aKeyStillReferencedByASingleVersionStaysEnabled() {
        storeSecrets(3);
        damage(path(1));
        promoteNewKeyAndRotate();
        clock.advance(GRACE.multipliedBy(2));

        rotate.disableUnreferencedKeys();

        assertThat(stage(OLD_KEY)).isEqualTo(Stage.RETIRING);
        assertThat(wrapper.disabledKeyIds).isEmpty();
        assertThat(retirementEntries()).isEmpty();
    }

    @Test
    void whileTheRotationRunsTheOldKeyKeepsUnwrapping() {
        storeSecrets(5);
        wrapper.primaryKeyId = NEW_KEY;
        rotate.start(admin);
        rotate.rewrapNextBatch();

        rotate.disableUnreferencedKeys();

        assertThat(stage(OLD_KEY)).isEqualTo(Stage.RETIRING);
        assertThat(read.read(owner, path(4)).value()).isEqualTo(SensitiveValue.ofUtf8("value-4"));
    }

    @Test
    void theNewPrimaryAndKeysAddedAfterTheStartAreNeverRetired() {
        storeSecrets(1);
        promoteNewKeyAndRotate();
        // The operator adds a key for the next rotation without promoting it yet.
        wrapper.keyIds.add(99);

        rotate.disableUnreferencedKeys();

        assertThat(rotate.progress().retiredKeys()).extracting(RetiredMasterKey::keyId).containsExactly(OLD_KEY);
    }

    @Test
    void aRestartedVaultKeepsTheKeyDisabled() {
        storeSecrets(1);
        promoteNewKeyAndRotate();
        rotate.disableUnreferencedKeys();
        wrapper.disabledKeyIds.clear(); // a restart reads the keyset file again, where the key is still enabled

        rotation().reconcileWithKeyset();

        assertThat(wrapper.disabledKeyIds).containsExactly(OLD_KEY);
        assertThat(retirementEntries()).containsExactly(tuple(AuditOperation.DISABLE_KEK_KEY, admin.id()));
    }

    @Test
    void theDestructionIsRecordedOnceWhenTheVaultStartsWithoutTheKey() {
        storeSecrets(1);
        promoteNewKeyAndRotate();
        rotate.disableUnreferencedKeys();
        clock.advance(GRACE.plusHours(1));
        // The operator removes the key from the keyset file and restarts the vault, twice.
        wrapper.keyIds.remove(OLD_KEY);
        wrapper.disabledKeyIds.clear();

        rotation().reconcileWithKeyset();
        Instant destroyedAt = clock.instant();
        clock.advance(Duration.ofHours(1));
        rotation().reconcileWithKeyset();

        assertThat(retired(OLD_KEY).destroyedAt()).contains(destroyedAt);
        assertThat(stage(OLD_KEY)).isEqualTo(Stage.DESTROYED);
        assertThat(retirementEntries()).containsExactly(
                tuple(AuditOperation.DISABLE_KEK_KEY, admin.id()),
                tuple(AuditOperation.DESTROY_KEK_KEY, admin.id()));
    }

    @Test
    void aKeyTheOperatorMadeThePrimaryAgainIsNoLongerRetired() {
        storeSecrets(1);
        promoteNewKeyAndRotate();
        rotate.disableUnreferencedKeys();
        wrapper.disabledKeyIds.clear();
        wrapper.primaryKeyId = OLD_KEY;

        rotation().reconcileWithKeyset();

        assertThat(rotate.progress().retiredKeys()).isEmpty();
        assertThat(wrapper.disabledKeyIds).isEmpty();
    }

    @Test
    void aKeyPreAddedForTheNextRotationIsNotRetired() {
        storeSecrets(1);
        // The operator already added the key of the next rotation, unused and not primary yet.
        wrapper.keyIds.add(99);
        promoteNewKeyAndRotate();

        rotate.disableUnreferencedKeys();

        assertThat(rotate.progress().retiredKeys()).extracting(RetiredMasterKey::keyId).containsExactly(OLD_KEY);
        assertThat(wrapper.disabledKeyIds).doesNotContain(99);
    }

    @Test
    void aDisabledKeyReferencedAgainIsNeverDestroyableAndARestartBringsItBack() {
        storeSecrets(2);
        promoteNewKeyAndRotate();
        rotate.disableUnreferencedKeys();
        clock.advance(GRACE.plusDays(1));
        // A backup restored during the grace brings back a version wrapped by the old key.
        SecretVersion restored = secrets.latest(path(0));
        secrets.replace(new SecretVersion(restored.id(), restored.path(), restored.version(), restored.ciphertext(),
                new WrappedDataKey(restored.wrappedKey().bytes(), OLD_KEY)));

        assertThat(stage(OLD_KEY)).isEqualTo(Stage.DISABLED);

        wrapper.disabledKeyIds.clear();
        rotation().reconcileWithKeyset();
        assertThat(stage(OLD_KEY)).isEqualTo(Stage.RETIRING);
        assertThat(wrapper.disabledKeyIds).isEmpty();
    }

    @Test
    void theGraceCannotBeNegative() {
        assertThatThrownBy(() -> new RotateMasterKey(rotations, retiredKeys, new Fakes.MasterKeyIncidents(), secrets, wrapper, audit, clock, 2,
                Duration.ofSeconds(-1))).isInstanceOf(IllegalArgumentException.class);
    }

    private RotateMasterKey rotation() {
        return new RotateMasterKey(rotations, retiredKeys, new Fakes.MasterKeyIncidents(), secrets, wrapper, audit, clock, 2, GRACE);
    }

    private void promoteNewKeyAndRotate() {
        wrapper.primaryKeyId = NEW_KEY;
        rotate.start(admin);
        while (rotate.rewrapNextBatch()) {
            // the scheduled worker loops the same way
        }
    }

    private Stage stage(int keyId) {
        MasterKeyRotationProgress progress = rotate.progress();
        return progress.stageOf(retired(keyId));
    }

    private RetiredMasterKey retired(int keyId) {
        return rotate.progress().retiredKeys().stream().filter(key -> key.keyId() == keyId).findFirst().orElseThrow();
    }

    private void storeSecrets(int count) {
        for (int i = 0; i < count; i++) {
            store.store(owner, path(i), SensitiveValue.ofUtf8("value-" + i));
        }
    }

    /** Replaces the wrapped data key with bytes that unwrap under no key, as tampering or corruption would. */
    private void damage(SecretPath path) {
        SecretVersion stored = secrets.latest(path);
        secrets.replace(new SecretVersion(stored.id(), stored.path(), stored.version(), stored.ciphertext(),
                new WrappedDataKey(new byte[] {1, 2, 3}, OLD_KEY)));
    }

    private static SecretPath path(int i) {
        return SecretPath.of("retire/key" + i);
    }

    private List<org.assertj.core.groups.Tuple> retirementEntries() {
        return chain.entries.stream()
                .map(AuditEntry::event)
                .filter(event -> event.operation() == AuditOperation.DISABLE_KEK_KEY
                        || event.operation() == AuditOperation.DESTROY_KEK_KEY)
                .map(event -> tuple(event.operation(), event.client()))
                .toList();
    }
}
