package io.github.pedromalex.vault.adapters.out.persistence;

import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.RetiredMasterKey;
import io.github.pedromalex.vault.domain.RetiredMasterKeyRepository;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;

/** The rows of {@code kek_retired_key}, one per KEK key on its way out. */
public class JdbcRetiredMasterKeyRepository implements RetiredMasterKeyRepository {

    private final JdbcClient jdbc;

    public JdbcRetiredMasterKeyRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public List<RetiredMasterKey> findAll() {
        return jdbc.sql("""
                select key_id, retired_by, disabled_at, destroyable_at, destroyed_at
                from kek_retired_key order by key_id
                """)
                .query((row, number) -> toKey(row))
                .list();
    }

    @Override
    public void save(RetiredMasterKey key) {
        jdbc.sql("""
                insert into kek_retired_key (key_id, retired_by, disabled_at, destroyable_at, destroyed_at)
                values (:keyId, :retiredBy, :disabledAt, :destroyableAt, :destroyedAt)
                on conflict (key_id) do update
                set retired_by = excluded.retired_by, disabled_at = excluded.disabled_at,
                    destroyable_at = excluded.destroyable_at, destroyed_at = excluded.destroyed_at
                """)
                .param("keyId", key.keyId())
                .param("retiredBy", key.retiredBy().value())
                .param("disabledAt", utc(key.disabledAt()))
                .param("destroyableAt", utc(key.destroyableAt()))
                .param("destroyedAt", utc(key.destroyedAt()))
                .update();
    }

    @Override
    public void delete(int keyId) {
        jdbc.sql("delete from kek_retired_key where key_id = :keyId").param("keyId", keyId).update();
    }

    private static OffsetDateTime utc(Optional<Instant> instant) {
        return instant.map(at -> at.atOffset(ZoneOffset.UTC)).orElse(null);
    }

    private static RetiredMasterKey toKey(ResultSet row) throws SQLException {
        return new RetiredMasterKey(row.getInt("key_id"), new ClientId(row.getObject("retired_by", UUID.class)),
                instant(row, "disabled_at"), instant(row, "destroyable_at"), instant(row, "destroyed_at"));
    }

    private static Optional<Instant> instant(ResultSet row, String column) throws SQLException {
        return Optional.ofNullable(row.getObject(column, OffsetDateTime.class)).map(OffsetDateTime::toInstant);
    }
}
