package io.github.pedromalex.vault.adapters.in.scheduling;

import io.github.pedromalex.vault.application.RespondToIncident;
import io.github.pedromalex.vault.application.RotateMasterKey;
import org.springframework.scheduling.annotation.Scheduled;

/**
 * Carries a master key rotation through, in the background (T3, ADR-0002). Every
 * {@code vault.kek-rotation.poll-interval} it looks for a running rotation and works through its batches until none
 * is left. Each batch commits on its own, with the point it reached, so a vault stopped midway loses at most the
 * batch in flight and the next start goes on from there, without anyone starting the rotation again. After the
 * batches it disables every retired KEK key no version references anymore. The response to a leaked master key
 * runs here too, first: the two never run at once, as starting an incident closes a running rotation.
 */
public class MasterKeyRotationWorker {

    private final RespondToIncident respondToIncident;
    private final RotateMasterKey rotateMasterKey;

    public MasterKeyRotationWorker(RespondToIncident respondToIncident, RotateMasterKey rotateMasterKey) {
        this.respondToIncident = respondToIncident;
        this.rotateMasterKey = rotateMasterKey;
    }

    // The first look waits one interval too, so a vault that has just started serves requests before it works.
    @Scheduled(fixedDelayString = "${vault.kek-rotation.poll-interval}",
            initialDelayString = "${vault.kek-rotation.poll-interval}")
    public void work() {
        // The scheduler interrupts its threads at shutdown; stopping between batches is always safe.
        while (!Thread.currentThread().isInterrupted() && respondToIncident.resealNextBatch()) {
            // Each call commits its batch, as below.
        }
        while (!Thread.currentThread().isInterrupted() && rotateMasterKey.rewrapNextBatch()) {
            // Each call commits its batch, so whatever stops this loop loses at most the batch in flight.
        }
        rotateMasterKey.disableUnreferencedKeys();
    }
}
