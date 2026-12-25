package io.github.pedromalex.vault.adapters.out.persistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.RetiredMasterKey;
import io.github.pedromalex.vault.domain.RetiredMasterKeyRepository;
import io.github.pedromalex.vault.support.IntegrationTest;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * The SQL behind the KEK keys on their way out (T3, ADR-0002): each key goes through its stages in one row, which
 * outlives the destruction, and the table refuses a disabled key without its destruction date. Key ids are drawn
 * per test, as the context, and its database, are shared.
 */
@IntegrationTest
class RetiredMasterKeyPersistenceIT {

    private static final Instant DISABLED_AT = Instant.parse("2027-01-18T10:15:30.123456Z");

    @Autowired
    private RetiredMasterKeyRepository retiredKeys;

    @Autowired
    private JdbcClient jdbc;

    @Test
    void aKeyKeepsEveryStageItWentThrough() {
        int keyId = newKeyId();
        RetiredMasterKey retiring = RetiredMasterKey.retiring(keyId, ClientId.newId());
        retiredKeys.save(retiring);
        assertThat(find(keyId)).isEqualTo(retiring);

        RetiredMasterKey disabled = retiring.disable(DISABLED_AT, Duration.ofDays(7));
        retiredKeys.save(disabled);
        assertThat(find(keyId)).isEqualTo(disabled);

        RetiredMasterKey destroyed = disabled.markDestroyed(DISABLED_AT.plus(Duration.ofDays(8)));
        retiredKeys.save(destroyed);
        assertThat(find(keyId)).isEqualTo(destroyed);
        assertThat(retiredKeys.findAll()).filteredOn(key -> key.keyId() == keyId).hasSize(1);
    }

    @Test
    void keysComeInKeyIdOrderAndADeletedOneIsGone() {
        int first = newKeyId();
        int second = first + 1;
        retiredKeys.save(RetiredMasterKey.retiring(second, ClientId.newId()));
        retiredKeys.save(RetiredMasterKey.retiring(first, ClientId.newId()));

        assertThat(retiredKeys.findAll()).extracting(RetiredMasterKey::keyId).containsSubsequence(first, second);

        retiredKeys.delete(first);
        assertThat(retiredKeys.findAll()).extracting(RetiredMasterKey::keyId).doesNotContain(first).contains(second);
    }

    @Test
    void theTableRefusesADisabledKeyWithoutItsDestructionDate() {
        assertThatThrownBy(() -> jdbc.sql("""
                insert into kek_retired_key (key_id, retired_by, disabled_at) values (:keyId, :admin, now())
                """).param("keyId", newKeyId()).param("admin", UUID.randomUUID()).update())
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    private RetiredMasterKey find(int keyId) {
        return retiredKeys.findAll().stream().filter(key -> key.keyId() == keyId).findFirst().orElseThrow();
    }

    /** Spaced so that a test may also use the next id. */
    private static int newKeyId() {
        return (int) (Math.abs(UUID.randomUUID().getMostSignificantBits()) % 1_000_000_000) * 2;
    }
}
