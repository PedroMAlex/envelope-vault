package io.github.pedromalex.vault.adapters.out.persistence;

import io.github.pedromalex.vault.domain.SecretAlreadyExistsException;
import io.github.pedromalex.vault.domain.SecretId;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.WrappedDataKey;
import java.util.Optional;
import java.util.UUID;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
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

    @Override
    @Transactional
    public void createFirstVersion(SecretVersion version) {
        try {
            jdbc.sql("insert into secret (id, path) values (:id, :path)")
                    .param("id", version.id().value())
                    .param("path", version.path().value())
                    .update();
        } catch (DuplicateKeyException e) {
            throw new SecretAlreadyExistsException();
        }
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
        return jdbc.sql("""
                select s.id, v.version, v.ciphertext, v.wrapped_dek, v.kek_key_id
                from secret s
                join secret_version v on v.secret_id = s.id
                where s.path = :path
                order by v.version desc
                limit 1
                """)
                .param("path", path.value())
                .query((row, number) -> new SecretVersion(
                        new SecretId(row.getObject("id", UUID.class)),
                        path,
                        row.getInt("version"),
                        row.getBytes("ciphertext"),
                        new WrappedDataKey(row.getBytes("wrapped_dek"), row.getInt("kek_key_id"))))
                .optional();
    }
}
