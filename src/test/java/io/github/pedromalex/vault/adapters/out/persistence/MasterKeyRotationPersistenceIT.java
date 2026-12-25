package io.github.pedromalex.vault.adapters.out.persistence;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.MasterKeyRotation;
import io.github.pedromalex.vault.domain.MasterKeyRotationRepository;
import io.github.pedromalex.vault.domain.SecretId;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.SecretVersionRef;
import io.github.pedromalex.vault.domain.WrappedDataKey;
import io.github.pedromalex.vault.support.IntegrationTest;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * The SQL behind a master key rotation (T3, ADR-0002): walking the versions not yet on a key in a stable order past
 * a cursor, swapping a wrapped key only if nobody changed it meanwhile, and keeping the rotation across restarts.
 *
 * <p>The queries look at every row, so the class gets a context, and a database, of its own: the property below
 * only makes its context differ from the shared one. Each test empties the secrets it relies on.
 */
@IntegrationTest
@TestPropertySource(properties = "vault.kek-rotation.batch-size=3")
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@DirtiesContext
class MasterKeyRotationPersistenceIT {

    private static final int OLD_KEY = 11;
    private static final int NEW_KEY = 22;

    @Autowired
    private SecretRepository secrets;

    @Autowired
    private MasterKeyRotationRepository rotations;

    @Autowired
    private JdbcClient jdbc;

    @Autowired
    private TransactionTemplate transactions;

    @Test
    @Order(1)
    void beforeAnyRotationThereIsNone() {
        assertThat(rotations.find()).isEmpty();
        assertThat(locked()).isEmpty();
    }

    @Test
    @Order(2)
    void aRotationIsKeptWithItsCursorAndItsEnd() {
        ClientId admin = ClientId.newId();
        Instant startedAt = Instant.parse("2027-01-18T10:15:30.123456Z");
        MasterKeyRotation running = MasterKeyRotation.start(admin, NEW_KEY, startedAt)
                .advancedTo(new SecretVersionRef(SecretId.newId(), 3));

        rotations.save(running);
        assertThat(rotations.find()).contains(running);

        MasterKeyRotation finished = running.finishedAt(startedAt.plusSeconds(60));
        rotations.save(finished);
        assertThat(locked()).contains(finished);
    }

    @Test
    @Order(3)
    void versionsOnOtherKeysComeInTheOrderOfTheDatabasePastTheCursor() {
        clearSecrets();
        // Java compares UUIDs as signed numbers, PostgreSQL as unsigned bytes: "8..." and "f..." sort after "0..."
        // here. The cursor is only ever compared by the database, so its order is the one that counts.
        SecretId low = id("00000000-0000-4000-8000-000000000001");
        SecretId middle = id("80000000-0000-4000-8000-000000000001");
        SecretId high = id("ffffffff-0000-4000-8000-000000000001");
        store(high, 1, OLD_KEY);
        store(low, 1, OLD_KEY);
        store(low, 2, NEW_KEY);
        store(middle, 1, OLD_KEY);
        store(middle, 2, OLD_KEY);

        assertThat(refs(secrets.findWrappedByOtherKeys(NEW_KEY, Optional.empty(), 10))).containsExactly(
                new SecretVersionRef(low, 1), new SecretVersionRef(middle, 1), new SecretVersionRef(middle, 2),
                new SecretVersionRef(high, 1));
        assertThat(refs(secrets.findWrappedByOtherKeys(NEW_KEY, Optional.of(new SecretVersionRef(middle, 1)), 10)))
                .containsExactly(new SecretVersionRef(middle, 2), new SecretVersionRef(high, 1));
        assertThat(refs(secrets.findWrappedByOtherKeys(NEW_KEY, Optional.empty(), 2)))
                .containsExactly(new SecretVersionRef(low, 1), new SecretVersionRef(middle, 1));
        assertThat(secrets.findWrappedByOtherKeys(NEW_KEY, Optional.empty(), 10))
                .allSatisfy(version -> assertThat(version.path().value()).startsWith("rotation/"));
    }

    @Test
    @Order(4)
    void replacingAWrappedKeyLeavesTheCiphertextAlone() {
        clearSecrets();
        SecretVersion stored = store(SecretId.newId(), 1, OLD_KEY);

        boolean replaced = secrets.replaceWrappedKey(stored, new WrappedDataKey(new byte[] {9, 9}, NEW_KEY));

        assertThat(replaced).isTrue();
        SecretVersion now = secrets.findVersion(stored.path(), 1).orElseThrow();
        assertThat(now.wrappedKey().bytes()).containsExactly(9, 9);
        assertThat(now.wrappedKey().kekKeyId()).isEqualTo(NEW_KEY);
        assertThat(now.ciphertext()).isEqualTo(stored.ciphertext());
        assertThat(secrets.countVersionsByKekKeyId()).isEqualTo(Map.of(NEW_KEY, 1L));
    }

    @Test
    @Order(5)
    void aVersionChangedOrDeletedMeanwhileIsNotReplaced() {
        clearSecrets();
        SecretVersion stored = store(SecretId.newId(), 1, OLD_KEY);
        secrets.replaceWrappedKey(stored, new WrappedDataKey(new byte[] {9, 9}, NEW_KEY));

        // A second worker holding the version as it was read before the first one replaced it.
        boolean stale = secrets.replaceWrappedKey(stored, new WrappedDataKey(new byte[] {7, 7}, 33));
        secrets.delete(stored.path());
        boolean deleted = secrets.replaceWrappedKey(stored, new WrappedDataKey(new byte[] {7, 7}, 33));

        assertThat(stale).isFalse();
        assertThat(deleted).isFalse();
        assertThat(secrets.countVersionsByKekKeyId()).isEmpty();
    }

    @Test
    @Order(6)
    void versionsAreCountedByTheKeyThatWrapsThem() {
        clearSecrets();
        SecretId first = SecretId.newId();
        store(first, 1, OLD_KEY);
        store(first, 2, NEW_KEY);
        store(SecretId.newId(), 1, OLD_KEY);

        assertThat(secrets.countVersionsByKekKeyId()).isEqualTo(Map.of(OLD_KEY, 2L, NEW_KEY, 1L));
    }

    private Optional<MasterKeyRotation> locked() {
        return transactions.execute(status -> rotations.lock());
    }

    private void clearSecrets() {
        jdbc.sql("delete from secret").update();
    }

    private SecretVersion store(SecretId id, int number, int kekKeyId) {
        SecretPath path = SecretPath.of("rotation/" + id);
        SecretVersion version = new SecretVersion(id, path, number, new byte[] {1, (byte) number},
                new WrappedDataKey(new byte[] {2, (byte) number}, kekKeyId));
        if (number == 1) {
            secrets.createFirstVersion(version);
        } else {
            secrets.addVersion(version, 5);
        }
        return version;
    }

    private static SecretId id(String uuid) {
        return new SecretId(UUID.fromString(uuid));
    }

    private static List<SecretVersionRef> refs(List<SecretVersion> versions) {
        return versions.stream().map(SecretVersion::ref).toList();
    }
}
