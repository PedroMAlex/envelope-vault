package io.github.pedromalex.vault.adapters.out.persistence;

import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientNotFoundException;
import io.github.pedromalex.vault.domain.ClientPolicies;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.PolicyRepository;
import io.github.pedromalex.vault.domain.SecretPath;
import java.sql.SQLException;
import java.util.List;
import java.util.Set;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** Stores path policies with plain SQL, one row per client and prefix. */
public class JdbcPolicyRepository implements PolicyRepository {

    /** PostgreSQL's SQLSTATE for foreign_key_violation. */
    private static final String FOREIGN_KEY_VIOLATION = "23503";

    private final JdbcClient jdbc;

    public JdbcPolicyRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    // NESTED: inside the transaction of a use case, a missing client undoes only this insert under a savepoint,
    // so the transaction stays usable to record the refusal. PostgreSQL would otherwise abort it.
    @Override
    @Transactional(propagation = Propagation.NESTED)
    public void grant(ClientId client, PathPolicy policy) {
        try {
            // "on conflict do nothing" makes a repeated grant harmless instead of an error.
            jdbc.sql("insert into client_policy (client_id, prefix) values (:client, :prefix) on conflict do nothing")
                    .param("client", client.value())
                    .param("prefix", policy.prefix().value())
                    .update();
        } catch (DataIntegrityViolationException e) {
            if (isForeignKeyViolation(e)) {
                throw new ClientNotFoundException();
            }
            throw e;
        }
    }

    @Override
    public boolean remove(ClientId client, PathPolicy policy) {
        return jdbc.sql("delete from client_policy where client_id = :client and prefix = :prefix")
                .param("client", client.value())
                .param("prefix", policy.prefix().value())
                .update() == 1;
    }

    @Override
    public ClientPolicies findByClient(ClientId client) {
        List<PathPolicy> policies = jdbc.sql("select prefix from client_policy where client_id = :client")
                .param("client", client.value())
                .query((row, number) -> new PathPolicy(SecretPath.of(row.getString("prefix"))))
                .list();
        return new ClientPolicies(Set.copyOf(policies));
    }

    /** Only a missing client means "not found"; any other constraint failure is a real error. */
    private static boolean isForeignKeyViolation(DataIntegrityViolationException e) {
        return e.getMostSpecificCause() instanceof SQLException sql
                && FOREIGN_KEY_VIOLATION.equals(sql.getSQLState());
    }
}
