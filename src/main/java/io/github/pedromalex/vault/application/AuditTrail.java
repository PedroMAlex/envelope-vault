package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AuditChainHead;
import io.github.pedromalex.vault.domain.AuditChainRepository;
import io.github.pedromalex.vault.domain.AuditEntry;
import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditMac;
import io.github.pedromalex.vault.domain.AuditMacs;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

/**
 * Appends events to the audit chain (threat T6, ADR-0004): locks the head, links the new entry to it with
 * the audit key's MAC and makes it the new head.
 *
 * <p>It must run inside the transaction of the operation it audits, which the use case decorators in
 * {@code config} open. Any failure here is thrown on, so that the operation is undone and denied: nothing
 * happens without a trace.
 */
public class AuditTrail {

    private final AuditChainRepository chain;
    private final AuditMacs macs;
    private final Clock clock;

    public AuditTrail(AuditChainRepository chain, AuditMacs macs, Clock clock) {
        this.chain = chain;
        this.macs = macs;
        this.clock = clock;
    }

    public void record(AuditEvent event) {
        AuditChainHead head = chain.lockHead();
        long sequence = head.sequence() + 1;
        Instant now = clock.instant().truncatedTo(ChronoUnit.MICROS);
        AuditMac mac = macs.compute(AuditEntry.macInput(sequence, now, event, head.mac()));
        chain.append(new AuditEntry(sequence, now, event, head.mac(), mac));
    }
}
