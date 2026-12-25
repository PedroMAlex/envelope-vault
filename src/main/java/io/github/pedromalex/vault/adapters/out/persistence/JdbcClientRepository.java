package io.github.pedromalex.vault.adapters.out.persistence;

import io.github.pedromalex.vault.domain.ApiKeyHash;
import io.github.pedromalex.vault.domain.BootstrapRefusedException;
import io.github.pedromalex.vault.domain.Client;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientNameTakenException;
import io.github.pedromalex.vault.domain.ClientRepository;
import io.github.pedromalex.vault.domain.ClientScope;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.annotation.Transactional;

/** Stores clients with plain SQL. Only the hash of each API key reaches the database. */
public class JdbcClientRepository implements ClientRepository {

    private final JdbcClient jdbc;

    public JdbcClientRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public void create(Client client) {
        try {
            jdbc.sql("insert into client (id, name, scope, key_hash) values (:id, :name, :scope, :keyHash)")
                    .param("id", client.id().value())
                    .param("name", client.name().value())
                    .param("scope", client.scope().name().toLowerCase(Locale.ROOT))
                    .param("keyHash", client.keyHash().bytes())
                    .update();
        } catch (DuplicateKeyException e) {
            // A duplicate key hash would mean two identical 256-bit random keys: in practice, the name.
            throw new ClientNameTakenException();
        }
    }

    @Override
    @Transactional
    public void createFirstAdmin(Client admin) {
        try {
            jdbc.sql("insert into bootstrap (done) values (true)").update();
        } catch (DuplicateKeyException e) {
            throw new BootstrapRefusedException();
        }
        create(admin);
    }

    @Override
    public Optional<Client> findActiveByKeyHash(ApiKeyHash keyHash) {
        return jdbc.sql("select id, name, scope, key_hash from client where key_hash = :keyHash and revoked_at is null")
                .param("keyHash", keyHash.bytes())
                .query((row, number) -> new Client(
                        new ClientId(row.getObject("id", UUID.class)),
                        ClientName.of(row.getString("name")),
                        ClientScope.valueOf(row.getString("scope").toUpperCase(Locale.ROOT)),
                        new ApiKeyHash(row.getBytes("key_hash"))))
                .optional();
    }

    @Override
    public boolean revoke(ClientId id) {
        // coalesce keeps the time of the first revocation when an admin revokes twice.
        return jdbc.sql("update client set revoked_at = coalesce(revoked_at, now()) where id = :id")
                .param("id", id.value())
                .update() == 1;
    }
}
