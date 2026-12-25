package io.github.pedromalex.vault.adapters.out.persistence;

import io.github.pedromalex.vault.domain.AuditChainHead;
import io.github.pedromalex.vault.domain.AuditChainRepository;
import io.github.pedromalex.vault.domain.AuditEntry;
import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditFilter;
import io.github.pedromalex.vault.domain.AuditMac;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.AuditOutcome;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.UnreadableAuditEntryException;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * The audit chain in PostgreSQL (ADR-0004). The single row of {@code audit_head} is the lock every writer
 * takes; the entries go to {@code audit_entry}, which is only ever inserted into and read back for the
 * admin's search and for checking the chain.
 */
public class JdbcAuditChainRepository implements AuditChainRepository {

    private final JdbcClient jdbc;

    public JdbcAuditChainRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public AuditChainHead lockHead() {
        return jdbc.sql("select sequence, mac from audit_head for update").query((row, n) -> toHead(row)).single();
    }

    private static AuditChainHead toHead(ResultSet row) throws SQLException {
        long sequence = row.getLong("sequence");
        byte[] mac = row.getBytes("mac");
        return mac == null ? AuditChainHead.empty() : new AuditChainHead(sequence, new AuditMac(mac));
    }

    @Override
    public void append(AuditEntry entry) {
        jdbc.sql("""
                insert into audit_entry (sequence, occurred_at, client_id, operation, path, version, subject_id,
                                         policy, outcome, previous_mac, mac)
                values (:sequence, :occurredAt, :clientId, :operation, :path, :version, :subjectId,
                        :policy, :outcome, :previousMac, :mac)
                """)
                .param("sequence", entry.sequence())
                .param("occurredAt", OffsetDateTime.ofInstant(entry.occurredAt(), ZoneOffset.UTC))
                .param("clientId", entry.event().client().value())
                .param("operation", entry.event().operation().name())
                .param("path", entry.event().path().map(path -> path.value()).orElse(null))
                .param("version", entry.event().version().orElse(null))
                .param("subjectId", entry.event().subject().map(ClientId::value).orElse(null))
                .param("policy", entry.event().policy().map(PathPolicy::toString).orElse(null))
                .param("outcome", entry.event().outcome().name())
                .param("previousMac", entry.previousMac().bytes())
                .param("mac", entry.mac().bytes())
                .update();
        // Guarded by the previous sequence, so an append that did not lock the head cannot move it.
        int moved = jdbc.sql("update audit_head set sequence = :sequence, mac = :mac where sequence = :previous")
                .param("sequence", entry.sequence())
                .param("mac", entry.mac().bytes())
                .param("previous", entry.sequence() - 1)
                .update();
        if (moved != 1) {
            throw new IllegalStateException("the audit head moved while it should have been locked");
        }
    }

    @Override
    public AuditChainHead currentHead() {
        return jdbc.sql("select sequence, mac from audit_head").query((row, n) -> toHead(row)).single();
    }

    @Override
    public List<AuditEntry> findOldestFirst(long after, int limit) {
        return jdbc.sql("""
                select sequence, occurred_at, client_id, operation, path, version, subject_id, policy, outcome,
                       previous_mac, mac
                from audit_entry
                where sequence > :after
                order by sequence
                limit :limit
                """)
                .param("after", after)
                .param("limit", limit)
                .query((row, n) -> toCheckedEntry(row))
                .list();
    }

    @Override
    public List<AuditEntry> findNewestFirst(AuditFilter filter, Optional<Long> before, int limit) {
        // Each condition mirrors AuditFilter.matches; the paths are compared with left(), not LIKE, because
        // a path may hold '_', which LIKE would read as a wildcard.
        List<String> conditions = new ArrayList<>();
        Map<String, Object> params = new HashMap<>();
        filter.client().ifPresent(client -> {
            conditions.add("(client_id = :client or subject_id = :client)");
            params.put("client", client.value());
        });
        filter.path().ifPresent(path -> {
            conditions.add("""
                    (path = :path or left(path, length(:path) + 1) = :path || '/'
                     or left(policy, length(policy) - 2) = :path or left(policy, length(:path) + 1) = :path || '/')""");
            params.put("path", path.value());
        });
        filter.from().ifPresent(from -> {
            conditions.add("occurred_at >= :from");
            params.put("from", OffsetDateTime.ofInstant(from, ZoneOffset.UTC));
        });
        filter.to().ifPresent(to -> {
            conditions.add("occurred_at < :to");
            params.put("to", OffsetDateTime.ofInstant(to, ZoneOffset.UTC));
        });
        before.ifPresent(sequence -> {
            conditions.add("sequence < :before");
            params.put("before", sequence);
        });
        params.put("limit", limit);
        String where = conditions.isEmpty() ? "" : "where " + String.join(" and ", conditions);
        return jdbc.sql("""
                select sequence, occurred_at, client_id, operation, path, version, subject_id, policy, outcome,
                       previous_mac, mac
                from audit_entry
                %s
                order by sequence desc
                limit :limit
                """.formatted(where))
                .params(params)
                .query((row, n) -> toEntry(row))
                .list();
    }

    /**
     * While checking the chain, a row edited into values the vault never writes is tampering to report, not a
     * fault: the checker gets it as such instead of a failed read.
     */
    private static AuditEntry toCheckedEntry(ResultSet row) throws SQLException {
        try {
            return toEntry(row);
        } catch (RuntimeException e) {
            throw new UnreadableAuditEntryException("the audit entry at sequence " + row.getLong("sequence")
                    + " no longer forms an entry", e);
        }
    }

    private static AuditEntry toEntry(ResultSet row) throws SQLException {
        String path = row.getString("path");
        String policy = row.getString("policy");
        UUID subject = row.getObject("subject_id", UUID.class);
        AuditEvent event = new AuditEvent(
                new ClientId(row.getObject("client_id", UUID.class)),
                AuditOperation.valueOf(row.getString("operation")),
                Optional.ofNullable(path).map(SecretPath::of),
                Optional.ofNullable(row.getObject("version", Integer.class)),
                Optional.ofNullable(subject).map(ClientId::new),
                Optional.ofNullable(policy).map(PathPolicy::parse),
                AuditOutcome.valueOf(row.getString("outcome")));
        return new AuditEntry(row.getLong("sequence"),
                row.getObject("occurred_at", OffsetDateTime.class).toInstant(), event,
                new AuditMac(row.getBytes("previous_mac")), new AuditMac(row.getBytes("mac")));
    }
}
