package io.github.pedromalex.vault.domain;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class AuditFilterTest {

    private static final Instant AT = Instant.parse("2027-01-11T10:00:00Z");
    private static final ClientId ADMIN = ClientId.newId();
    private static final ClientId BILLING = ClientId.newId();

    @Test
    void aClientMatchesWhetherItActedOrWasActedOn() {
        AuditEntry register = entry(AuditEvent.admin(ADMIN, AuditOperation.REGISTER_CLIENT, BILLING, null,
                AuditOutcome.ALLOWED));

        assertThat(byClient(ADMIN).matches(register)).isTrue();
        assertThat(byClient(BILLING).matches(register)).isTrue();
        assertThat(byClient(ClientId.newId()).matches(register)).isFalse();
    }

    @Test
    void aPathMatchesSegmentBySegmentOnSecretPathsAndPolicyPrefixes() {
        AuditEntry read = entry(AuditEvent.of(BILLING, AuditOperation.READ, SecretPath.of("pay_ments/key"), 1,
                AuditOutcome.ALLOWED));
        AuditEntry grant = entry(AuditEvent.admin(ADMIN, AuditOperation.GRANT_POLICY, BILLING,
                PathPolicy.parse("pay_ments/stripe/*"), AuditOutcome.ALLOWED));
        AuditEntry listAll = entry(AuditEvent.of(BILLING, AuditOperation.LIST, null, null, AuditOutcome.ALLOWED));

        assertThat(byPath("pay_ments").matches(read)).isTrue();
        assertThat(byPath("pay_ments/key").matches(read)).isTrue();
        assertThat(byPath("pay_ments").matches(grant)).isTrue();
        assertThat(byPath("pay_ments/stripe").matches(grant)).isTrue();
        // Segment by segment, not by characters: "pay" is not a prefix of "pay_ments".
        assertThat(byPath("pay").matches(read)).isFalse();
        assertThat(byPath("pay").matches(grant)).isFalse();
        // A policy on a wider prefix is not "under" a narrower path.
        assertThat(byPath("pay_ments/stripe/live").matches(grant)).isFalse();
        assertThat(byPath("pay_ments").matches(listAll)).isFalse();
    }

    @Test
    void thePeriodIncludesItsStartAndExcludesItsEnd() {
        AuditEntry entry = entry(AuditEvent.of(BILLING, AuditOperation.LIST, null, null, AuditOutcome.ALLOWED));

        assertThat(period(AT, AT.plusSeconds(1)).matches(entry)).isTrue();
        assertThat(period(AT.minusSeconds(1), AT).matches(entry)).isFalse();
        assertThat(period(AT.plusSeconds(1), AT.plusSeconds(2)).matches(entry)).isFalse();
        assertThat(AuditFilter.none().matches(entry)).isTrue();
    }

    private static AuditEntry entry(AuditEvent event) {
        return new AuditEntry(1, AT, event, AuditMac.INITIAL, AuditMac.INITIAL);
    }

    private static AuditFilter byClient(ClientId client) {
        return new AuditFilter(Optional.of(client), Optional.empty(), Optional.empty(), Optional.empty());
    }

    private static AuditFilter byPath(String path) {
        return new AuditFilter(Optional.empty(), Optional.of(SecretPath.of(path)), Optional.empty(), Optional.empty());
    }

    private static AuditFilter period(Instant from, Instant to) {
        return new AuditFilter(Optional.empty(), Optional.empty(), Optional.of(from), Optional.of(to));
    }
}
