package io.github.pedromalex.vault.adapters.out.persistence;

import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.MasterKeyIncident;
import io.github.pedromalex.vault.domain.MasterKeyIncidentRepository;
import io.github.pedromalex.vault.domain.SecretId;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretVersionRef;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;

/** The single row of {@code kek_incident}, which the migration creates empty, and the paths it affected. */
public class JdbcMasterKeyIncidentRepository implements MasterKeyIncidentRepository {

    private static final String SELECT = """
            select started_by, target_key_id, started_at, finished_at, cursor_secret, cursor_version, skipped
            from kek_incident
            """;

    private final JdbcClient jdbc;

    public JdbcMasterKeyIncidentRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<MasterKeyIncident> lock() {
        return jdbc.sql(SELECT + " for update").query((row, number) -> toIncident(row)).single();
    }

    @Override
    public Optional<MasterKeyIncident> find() {
        return jdbc.sql(SELECT).query((row, number) -> toIncident(row)).single();
    }

    @Override
    public void save(MasterKeyIncident incident) {
        jdbc.sql("""
                update kek_incident
                set started_by = :startedBy, target_key_id = :target, started_at = :startedAt,
                    finished_at = :finishedAt, cursor_secret = :cursorSecret, cursor_version = :cursorVersion,
                    skipped = :skipped
                """)
                .param("startedBy", incident.startedBy().value())
                .param("target", incident.targetKeyId())
                .param("startedAt", incident.startedAt().atOffset(ZoneOffset.UTC))
                .param("finishedAt", incident.finishedAt().map(at -> at.atOffset(ZoneOffset.UTC)).orElse(null))
                .param("cursorSecret", incident.cursor().map(ref -> ref.secretId().value()).orElse(null))
                .param("cursorVersion", incident.cursor().map(SecretVersionRef::version).orElse(null))
                .param("skipped", incident.skipped())
                .update();
    }

    @Override
    public void addAffectedPath(SecretPath path) {
        jdbc.sql("insert into kek_incident_affected_path (path) values (:path) on conflict do nothing")
                .param("path", path.value())
                .update();
    }

    @Override
    public List<SecretPath> affectedPaths() {
        return jdbc.sql("select path from kek_incident_affected_path order by path")
                .query((row, number) -> SecretPath.of(row.getString("path")))
                .list();
    }

    @Override
    public void clearAffectedPaths() {
        jdbc.sql("delete from kek_incident_affected_path").update();
    }

    private static Optional<MasterKeyIncident> toIncident(ResultSet row) throws SQLException {
        UUID startedBy = row.getObject("started_by", UUID.class);
        if (startedBy == null) {
            return Optional.empty();
        }
        UUID cursorSecret = row.getObject("cursor_secret", UUID.class);
        Optional<SecretVersionRef> cursor = cursorSecret == null
                ? Optional.empty()
                : Optional.of(new SecretVersionRef(new SecretId(cursorSecret), row.getInt("cursor_version")));
        return Optional.of(new MasterKeyIncident(new ClientId(startedBy), row.getInt("target_key_id"),
                row.getObject("started_at", OffsetDateTime.class).toInstant(), cursor,
                Optional.ofNullable(row.getObject("finished_at", OffsetDateTime.class))
                        .map(OffsetDateTime::toInstant), row.getInt("skipped")));
    }
}
