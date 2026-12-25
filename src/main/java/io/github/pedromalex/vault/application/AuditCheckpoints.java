package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AuditChainHead;
import io.github.pedromalex.vault.domain.AuditChainRepository;
import io.github.pedromalex.vault.domain.AuditEntry;
import io.github.pedromalex.vault.domain.AuditMac;
import io.github.pedromalex.vault.domain.AuditMacs;
import io.github.pedromalex.vault.domain.UnreadableAuditEntryException;
import java.util.List;

/**
 * Anchors the audit chain outside the database and checks it against an anchor (T6, ADR-0004, items 5 and 6).
 *
 * <p>The MACs keep someone with only the database from editing, removing or inserting an entry: rebuilding
 * the links needs the audit key. They cannot show that the last entries were cut off, since what remains is
 * still a valid chain. A checkpoint does: the sequence and MAC of the head, published where the database
 * cannot reach, must still be in the chain when it is checked later.
 */
public class AuditCheckpoints {

    /** Entries read at a time while checking, so a long chain never sits in memory whole. */
    static final int BATCH_SIZE = 1000;

    private final AuditChainRepository chain;
    private final AuditMacs macs;

    public AuditCheckpoints(AuditChainRepository chain, AuditMacs macs) {
        this.chain = chain;
        this.macs = macs;
    }

    /** The checkpoint to publish: the head of the chain right now. */
    public AuditChainHead take() {
        return chain.currentHead();
    }

    /**
     * Checks the chain from its first entry: sequences without gaps, each entry linked to the MAC before it,
     * each MAC valid under the audit key, and at the checkpoint's sequence an entry with the checkpoint's MAC.
     * Entries added after the checkpoint are checked too. Takes no lock, so the vault keeps running meanwhile.
     *
     * @throws InvalidCheckpointException for a checkpoint of an empty chain with a MAC other than the initial one,
     *     which no chain can ever have published
     */
    public AuditVerification verify(AuditChainHead checkpoint) {
        if (checkpoint.sequence() == 0 && !checkpoint.mac().equals(AuditMac.INITIAL)) {
            throw new InvalidCheckpointException("a checkpoint at sequence 0 carries the initial MAC");
        }
        long checked = 0;
        AuditMac previous = AuditMac.INITIAL;
        // Drops to 1 once a batch holds an unreadable row, and stays there: the next reads end at that row.
        int readSize = BATCH_SIZE;
        while (true) {
            List<AuditEntry> batch;
            try {
                batch = chain.findOldestFirst(checked, readSize);
            } catch (UnreadableAuditEntryException e) {
                if (readSize == 1) {
                    // The next row is unreadable: whether its sequence is the next one or a later one, the
                    // chain breaks at the next position.
                    return AuditVerification.brokenAt(checked + 1);
                }
                // Somewhere in this batch; reading one entry at a time finds which, within one batch of reads.
                readSize = 1;
                continue;
            }
            for (AuditEntry entry : batch) {
                long position = checked + 1;
                if (!holds(entry, position, previous, checkpoint)) {
                    return AuditVerification.brokenAt(position);
                }
                previous = entry.mac();
                checked = position;
            }
            if (batch.size() < readSize) {
                break;
            }
        }
        if (checked < checkpoint.sequence()) {
            // The chain ends before the checkpoint: its last entries were cut off.
            return AuditVerification.brokenAt(checked + 1);
        }
        return AuditVerification.intact(checked);
    }

    private boolean holds(AuditEntry entry, long position, AuditMac previous, AuditChainHead checkpoint) {
        if (entry.sequence() != position || !entry.previousMac().equals(previous)) {
            return false;
        }
        // The MAC is checked over the previous MAC as verified, not as stored, so every link rests on the key.
        byte[] input = AuditEntry.macInput(entry.sequence(), entry.occurredAt(), entry.event(), previous);
        if (!macs.verify(input, entry.mac())) {
            return false;
        }
        return position != checkpoint.sequence() || entry.mac().equals(checkpoint.mac());
    }
}
