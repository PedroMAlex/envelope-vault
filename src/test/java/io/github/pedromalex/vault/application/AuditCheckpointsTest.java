package io.github.pedromalex.vault.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.domain.AuditChainHead;
import io.github.pedromalex.vault.domain.AuditEntry;
import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditMac;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.AuditOutcome;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.SecretPath;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * T6, ADR-0004: the chain is checked from its first entry against a checkpoint taken from the log, and the
 * first broken position is reported. Each test plays an insider who can write to the database but has no
 * audit key.
 */
class AuditCheckpointsTest {

    private static final ClientId CLIENT = ClientId.newId();

    private final Fakes.AuditChain chain = new Fakes.AuditChain();
    private final Fakes.Macs macs = new Fakes.Macs();
    private final AuditTrail trail = Fakes.auditTrail(chain);
    private final AuditCheckpoints checkpoints = new AuditCheckpoints(chain, macs);

    @Test
    void theCheckpointIsTheCurrentHeadOfTheChain() {
        assertThat(checkpoints.take()).isEqualTo(AuditChainHead.empty());

        record(3);

        assertThat(checkpoints.take()).isEqualTo(new AuditChainHead(3, chain.entries.get(2).mac()));
    }

    @Test
    void anUntouchedChainIsIntactAgainstItsLatestAndAnEarlierCheckpoint() {
        record(3);
        AuditChainHead earlier = checkpoints.take();
        record(2);

        assertThat(checkpoints.verify(earlier)).isEqualTo(AuditVerification.intact(5));
        assertThat(checkpoints.verify(checkpoints.take())).isEqualTo(AuditVerification.intact(5));
    }

    @Test
    void anEmptyChainIsIntactAgainstTheCheckpointOfAnEmptyChain() {
        assertThat(checkpoints.verify(checkpoints.take())).isEqualTo(AuditVerification.intact(0));
    }

    @Test
    void anEditedEntryIsTheFirstBrokenPosition() {
        record(5);
        AuditChainHead checkpoint = checkpoints.take();
        AuditEntry third = chain.entries.get(2);
        AuditEvent hidden = new AuditEvent(third.event().client(), third.event().operation(), third.event().path(),
                third.event().version(), third.event().subject(), third.event().policy(), AuditOutcome.DENIED);
        chain.entries.set(2, new AuditEntry(3, third.occurredAt(), hidden, third.previousMac(), third.mac()));

        assertThat(checkpoints.verify(checkpoint)).isEqualTo(AuditVerification.brokenAt(3));
    }

    @Test
    void aReplacedMacIsTheFirstBrokenPosition() {
        record(5);
        AuditChainHead checkpoint = checkpoints.take();
        AuditEntry third = chain.entries.get(2);
        chain.entries.set(2, new AuditEntry(3, third.occurredAt(), third.event(), third.previousMac(),
                new AuditMac(new byte[32])));

        assertThat(checkpoints.verify(checkpoint)).isEqualTo(AuditVerification.brokenAt(3));
    }

    @Test
    void aRemovedEntryIsTheFirstBrokenPosition() {
        record(5);
        AuditChainHead checkpoint = checkpoints.take();
        chain.entries.remove(2);

        assertThat(checkpoints.verify(checkpoint)).isEqualTo(AuditVerification.brokenAt(3));
    }

    @Test
    void aRemovedEntryIsFoundEvenWhenTheRestOfTheChainIsRebuiltWithoutTheKey() {
        record(5);
        chain.entries.remove(2);
        rebuildWithoutTheKey(2);

        // Against its own head the rebuilt chain is still caught: the links are not MACs of the audit key.
        assertThat(checkpoints.verify(new AuditChainHead(4, chain.entries.getLast().mac())))
                .isEqualTo(AuditVerification.brokenAt(3));
    }

    @Test
    void cuttingTheLastEntriesIsFoundAgainstACheckpointTakenBefore() {
        record(5);
        AuditChainHead checkpoint = checkpoints.take();
        chain.entries.subList(3, 5).clear();

        assertThat(checkpoints.verify(checkpoint)).isEqualTo(AuditVerification.brokenAt(4));
    }

    @Test
    void aCheckpointWhoseMacDiffersFromTheEntryAtItsSequenceIsABreakThere() {
        record(5);
        AuditChainHead wrong = new AuditChainHead(3, chain.entries.get(1).mac());

        assertThat(checkpoints.verify(wrong)).isEqualTo(AuditVerification.brokenAt(3));
    }

    @Test
    void aBreakBeforeTheCheckpointIsReportedFirst() {
        record(5);
        chain.entries.remove(1);

        assertThat(checkpoints.verify(new AuditChainHead(4, new AuditMac(new byte[32]))))
                .isEqualTo(AuditVerification.brokenAt(2));
    }

    @Test
    void aChainLongerThanOneReadIsCheckedToItsEnd() {
        record(AuditCheckpoints.BATCH_SIZE * 2 + 1);
        AuditChainHead checkpoint = checkpoints.take();
        assertThat(checkpoints.verify(checkpoint)).isEqualTo(AuditVerification.intact(AuditCheckpoints.BATCH_SIZE * 2L + 1));

        int position = AuditCheckpoints.BATCH_SIZE + 7;
        AuditEntry entry = chain.entries.get(position - 1);
        chain.entries.set(position - 1, new AuditEntry(position, entry.occurredAt().plusSeconds(1), entry.event(),
                entry.previousMac(), entry.mac()));

        assertThat(checkpoints.verify(checkpoint)).isEqualTo(AuditVerification.brokenAt(position));
    }

    @Test
    void anEntryThatCanNoLongerBeReadIsTheFirstBrokenPosition() {
        record(AuditCheckpoints.BATCH_SIZE + 5);
        AuditChainHead checkpoint = checkpoints.take();
        chain.unreadable.add(AuditCheckpoints.BATCH_SIZE + 3L);

        assertThat(checkpoints.verify(checkpoint)).isEqualTo(AuditVerification.brokenAt(AuditCheckpoints.BATCH_SIZE + 3L));
    }

    @Test
    void anUnreadableRowAfterAGapBreaksTheChainAtTheGap() {
        record(5);
        AuditChainHead checkpoint = checkpoints.take();
        chain.entries.remove(2);
        chain.unreadable.add(4L);

        assertThat(checkpoints.verify(checkpoint)).isEqualTo(AuditVerification.brokenAt(3));
    }

    @Test
    void anEmptyChainHasNoCheckpointOtherThanTheInitialMac() {
        assertThatThrownBy(() -> checkpoints.verify(new AuditChainHead(0, new AuditMac(new byte[] {1}))))
                .isInstanceOf(InvalidCheckpointException.class);
    }

    private void record(int count) {
        for (int i = 0; i < count; i++) {
            trail.record(AuditEvent.of(CLIENT, AuditOperation.READ, SecretPath.of("payments/key" + i), 1,
                    AuditOutcome.ALLOWED));
        }
    }

    /** Renumbers the entries from {@code index} on and links them again, with MACs of a key that is not the audit key. */
    private void rebuildWithoutTheKey(int index) {
        Fakes.Macs guessed = new Fakes.Macs("not-the-audit-key");
        AuditMac previous = chain.entries.get(index - 1).mac();
        List<AuditEntry> rest = List.copyOf(chain.entries.subList(index, chain.entries.size()));
        for (int i = 0; i < rest.size(); i++) {
            AuditEntry entry = rest.get(i);
            long sequence = index + 1 + i;
            AuditMac mac = guessed.compute(AuditEntry.macInput(sequence, entry.occurredAt(), entry.event(), previous));
            chain.entries.set(index + i, new AuditEntry(sequence, entry.occurredAt(), entry.event(), previous, mac));
            previous = mac;
        }
    }
}
