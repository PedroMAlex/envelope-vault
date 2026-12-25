package io.github.pedromalex.vault.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.domain.AuditEntry;
import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditMac;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.AuditOutcome;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.SecretPath;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;

class AuditTrailTest {

    private static final AuditEvent EVENT =
            AuditEvent.of(ClientId.newId(), AuditOperation.READ, SecretPath.of("payments/key"), 1, AuditOutcome.ALLOWED);

    private final Fakes.AuditChain chain = new Fakes.AuditChain();
    private final Fakes.Macs macs = new Fakes.Macs();

    @Test
    void theFirstEntryLinksToTheInitialMac() {
        Fakes.auditTrail(chain).record(EVENT);

        AuditEntry first = chain.entries.getFirst();
        assertThat(first.sequence()).isEqualTo(1);
        assertThat(first.previousMac()).isEqualTo(AuditMac.INITIAL);
        assertThat(first.event()).isEqualTo(EVENT);
    }

    @Test
    void eachEntryIsAuthenticatedTogetherWithTheMacBeforeIt() {
        AuditTrail trail = Fakes.auditTrail(chain);
        trail.record(EVENT);
        trail.record(EVENT);

        AuditEntry first = chain.entries.get(0);
        AuditEntry second = chain.entries.get(1);
        assertThat(second.sequence()).isEqualTo(2);
        assertThat(second.previousMac()).isEqualTo(first.mac());
        assertThat(second.mac()).isEqualTo(
                macs.compute(AuditEntry.macInput(2, second.occurredAt(), EVENT, first.mac())));
        assertThat(second.mac()).isNotEqualTo(first.mac());
    }

    @Test
    void theTimeComesFromTheClockCutToMicroseconds() {
        Clock clock = Clock.fixed(Instant.parse("2027-01-11T10:00:00.123456789Z"), ZoneOffset.UTC);

        new AuditTrail(chain, macs, clock).record(EVENT);

        assertThat(chain.entries.getFirst().occurredAt()).isEqualTo(Instant.parse("2027-01-11T10:00:00.123456Z"));
    }

    @Test
    void aFailedAppendFailsTheRecording() {
        chain.failNextAppend = true;

        assertThatThrownBy(() -> Fakes.auditTrail(chain).record(EVENT)).isInstanceOf(IllegalStateException.class);
        assertThat(chain.entries).isEmpty();
    }
}
