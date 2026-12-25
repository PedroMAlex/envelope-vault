package io.github.pedromalex.vault.adapters.out.persistence;

import io.github.pedromalex.vault.domain.AuditChainHead;
import io.github.pedromalex.vault.domain.AuditChainRepository;
import io.github.pedromalex.vault.domain.AuditEntry;
import io.github.pedromalex.vault.domain.AuditMac;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * The audit chain in PostgreSQL (ADR-0004). The single row of {@code audit_head} is the lock every writer
 * takes; the entries go to {@code audit_entry}, which is only ever inserted into.
 */
public class JdbcAuditChainRepository implements AuditChainRepository {

    private final JdbcClient jdbc;

    public JdbcAuditChainRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public AuditChainHead lockHead() {
        return jdbc.sql("select sequence, mac from audit_head for update")
                .query((row, n) -> {
                    long sequence = row.getLong("sequence");
                    byte[] mac = row.getBytes("mac");
                    return mac == null ? AuditChainHead.empty() : new AuditChainHead(sequence, new AuditMac(mac));
                })
                .single();
    }

    @Override
    public void append(AuditEntry entry) {
        jdbc.sql("""
                insert into audit_entry
                    (sequence, occurred_at, client_id, operation, path, version, outcome, previous_mac, mac)
                values
                    (:sequence, :occurredAt, :clientId, :operation, :path, :version, :outcome, :previousMac, :mac)
                """)
                .param("sequence", entry.sequence())
                .param("occurredAt", OffsetDateTime.ofInstant(entry.occurredAt(), ZoneOffset.UTC))
                .param("clientId", entry.event().client().value())
                .param("operation", entry.event().operation().name())
                .param("path", entry.event().path().map(path -> path.value()).orElse(null))
                .param("version", entry.event().version().orElse(null))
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
}
