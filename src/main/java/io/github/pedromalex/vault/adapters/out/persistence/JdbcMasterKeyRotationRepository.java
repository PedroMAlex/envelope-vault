package io.github.pedromalex.vault.adapters.out.persistence;

import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.MasterKeyRotation;
import io.github.pedromalex.vault.domain.MasterKeyRotationRepository;
import io.github.pedromalex.vault.domain.SecretId;
import io.github.pedromalex.vault.domain.SecretVersionRef;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;

/** The single row of {@code kek_rotation}, which the migration creates empty. */
public class JdbcMasterKeyRotationRepository implements MasterKeyRotationRepository {

    private static final String SELECT = """
            select started_by, target_key_id, started_at, finished_at, cursor_secret, cursor_version
            from kek_rotation
            """;

    private final JdbcClient jdbc;

    public JdbcMasterKeyRotationRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<MasterKeyRotation> lock() {
        return jdbc.sql(SELECT + " for update").query((row, number) -> toRotation(row)).single();
    }

    @Override
    public Optional<MasterKeyRotation> find() {
        return jdbc.sql(SELECT).query((row, number) -> toRotation(row)).single();
    }

    @Override
    public void save(MasterKeyRotation rotation) {
        jdbc.sql("""
                update kek_rotation
                set started_by = :startedBy, target_key_id = :target, started_at = :startedAt,
                    finished_at = :finishedAt, cursor_secret = :cursorSecret, cursor_version = :cursorVersion
                """)
                .param("startedBy", rotation.startedBy().value())
                .param("target", rotation.targetKeyId())
                .param("startedAt", rotation.startedAt().atOffset(ZoneOffset.UTC))
                .param("finishedAt", rotation.finishedAt().map(at -> at.atOffset(ZoneOffset.UTC)).orElse(null))
                .param("cursorSecret", rotation.cursor().map(ref -> ref.secretId().value()).orElse(null))
                .param("cursorVersion", rotation.cursor().map(SecretVersionRef::version).orElse(null))
                .update();
    }

    private static Optional<MasterKeyRotation> toRotation(ResultSet row) throws SQLException {
        UUID startedBy = row.getObject("started_by", UUID.class);
        if (startedBy == null) {
            return Optional.empty();
        }
        UUID cursorSecret = row.getObject("cursor_secret", UUID.class);
        Optional<SecretVersionRef> cursor = cursorSecret == null
                ? Optional.empty()
                : Optional.of(new SecretVersionRef(new SecretId(cursorSecret), row.getInt("cursor_version")));
        return Optional.of(new MasterKeyRotation(new ClientId(startedBy), row.getInt("target_key_id"),
                row.getObject("started_at", OffsetDateTime.class).toInstant(), cursor,
                Optional.ofNullable(row.getObject("finished_at", OffsetDateTime.class))
                        .map(OffsetDateTime::toInstant)));
    }
}
