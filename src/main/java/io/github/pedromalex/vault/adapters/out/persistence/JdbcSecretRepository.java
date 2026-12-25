package io.github.pedromalex.vault.adapters.out.persistence;

import io.github.pedromalex.vault.domain.SecretAlreadyExistsException;
import io.github.pedromalex.vault.domain.SecretId;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretSummary;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.VersionConflictException;
import io.github.pedromalex.vault.domain.WrappedDataKey;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Stores secrets with plain SQL through {@link JdbcClient}. Every column that comes from a secret is
 * ciphertext or a wrapped key; this class never handles a value in clear.
 */
public class JdbcSecretRepository implements SecretRepository {

    private final JdbcClient jdbc;

    public JdbcSecretRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    // NESTED: inside the transaction of a use case these run under a savepoint, so losing a race undoes only
    // this insert and leaves the transaction usable for the retry and the audit entry. PostgreSQL would
    // otherwise abort the whole transaction on the duplicate key.
    @Override
    @Transactional(propagation = Propagation.NESTED)
    public void createFirstVersion(SecretVersion version) {
        try {
            jdbc.sql("insert into secret (id, path) values (:id, :path)")
                    .param("id", version.id().value())
                    .param("path", version.path().value())
                    .update();
        } catch (DuplicateKeyException e) {
            throw new SecretAlreadyExistsException();
        }
        insertVersion(version);
    }

    @Override
    @Transactional(propagation = Propagation.NESTED)
    public void addVersion(SecretVersion version, int retained) {
        try {
            insertVersion(version);
        } catch (DataIntegrityViolationException e) {
            // Duplicate key: another writer took this version. Foreign key: the secret was deleted in
            // between. Either way the caller retries from the current state.
            throw new VersionConflictException();
        }
        // The wrapped data key goes with the row, so the live database can no longer decrypt the value.
        // Backups taken earlier still can, until the master key that wrapped it is destroyed.
        jdbc.sql("delete from secret_version where secret_id = :id and version <= :oldest")
                .param("id", version.id().value())
                .param("oldest", version.version() - retained)
                .update();
    }

    private void insertVersion(SecretVersion version) {
        jdbc.sql("""
                insert into secret_version (secret_id, version, ciphertext, wrapped_dek, kek_key_id)
                values (:id, :version, :ciphertext, :wrappedDek, :kekKeyId)
                """)
                .param("id", version.id().value())
                .param("version", version.version())
                .param("ciphertext", version.ciphertext())
                .param("wrappedDek", version.wrappedKey().bytes())
                .param("kekKeyId", version.wrappedKey().kekKeyId())
                .update();
    }

    @Override
    public Optional<SecretVersion> findLatest(SecretPath path) {
        return jdbc.sql(SELECT_VERSION + " where s.path = :path order by v.version desc limit 1")
                .param("path", path.value())
                .query((row, number) -> toVersion(path, row))
                .optional();
    }

    @Override
    public Optional<SecretVersion> findVersion(SecretPath path, int version) {
        return jdbc.sql(SELECT_VERSION + " where s.path = :path and v.version = :version")
                .param("path", path.value())
                .param("version", version)
                .query((row, number) -> toVersion(path, row))
                .optional();
    }

    @Override
    public List<SecretSummary> list(Optional<SecretPath> prefix) {
        // starts_with, not LIKE: '_' is valid in paths and would be a LIKE wildcard ("team_1" matching "teamX1").
        return jdbc.sql("""
                select s.path, array_agg(v.version order by v.version) as versions
                from secret s
                join secret_version v on v.secret_id = s.id
                where cast(:prefix as varchar) is null
                   or s.path = :prefix
                   or starts_with(s.path, :prefix || '/')
                group by s.path
                order by s.path
                """)
                .param("prefix", prefix.map(SecretPath::value).orElse(null))
                .query((row, number) -> new SecretSummary(
                        SecretPath.of(row.getString("path")),
                        Arrays.asList((Integer[]) row.getArray("versions").getArray())))
                .list();
    }

    @Override
    public boolean delete(SecretPath path) {
        // The foreign key cascades: every version and wrapped data key goes with the secret.
        return jdbc.sql("delete from secret where path = :path").param("path", path.value()).update() > 0;
    }

    private static final String SELECT_VERSION = """
            select s.id, v.version, v.ciphertext, v.wrapped_dek, v.kek_key_id
            from secret s
            join secret_version v on v.secret_id = s.id
            """;

    private static SecretVersion toVersion(SecretPath path, ResultSet row) throws SQLException {
        return new SecretVersion(
                new SecretId(row.getObject("id", UUID.class)),
                path,
                row.getInt("version"),
                row.getBytes("ciphertext"),
                new WrappedDataKey(row.getBytes("wrapped_dek"), row.getInt("kek_key_id")));
    }
}
