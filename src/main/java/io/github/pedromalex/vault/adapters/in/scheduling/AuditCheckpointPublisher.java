package io.github.pedromalex.vault.adapters.in.scheduling;

import io.github.pedromalex.vault.application.AuditCheckpoints;
import io.github.pedromalex.vault.domain.AuditChainHead;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.scheduling.annotation.Scheduled;

/**
 * Anchors the audit chain in the application log (T6, ADR-0004, item 5): every
 * {@code vault.audit.checkpoint-interval}, and once more when the vault shuts down, it logs the line
 * {@code audit checkpoint seq=<n> head=<mac>}. The log is collected by a platform the database's owners do
 * not control, so the line survives anyone who cuts the last entries off the chain.
 *
 * <p>The shutdown checkpoint runs after the web server has stopped taking requests and before the database
 * pool closes, so it covers the last entry the vault ever wrote. An abrupt crash skips it, which widens the
 * window until the next checkpoint, as the ADR accepts.
 */
public class AuditCheckpointPublisher implements DisposableBean {

    private static final Logger log = LoggerFactory.getLogger(AuditCheckpointPublisher.class);

    private final AuditCheckpoints checkpoints;

    public AuditCheckpointPublisher(AuditCheckpoints checkpoints) {
        this.checkpoints = checkpoints;
    }

    // The first checkpoint waits one interval, as each one after it: the ADR asks for one an hour, not one per start.
    @Scheduled(fixedRateString = "${vault.audit.checkpoint-interval}",
            initialDelayString = "${vault.audit.checkpoint-interval}")
    public void publish() {
        AuditChainHead head = checkpoints.take();
        // The MAC is no secret: forging the next one still needs the audit key.
        log.info("audit checkpoint seq={} head={}", head.sequence(), head.mac().toHex());
    }

    @Override
    public void destroy() {
        publish();
    }
}
