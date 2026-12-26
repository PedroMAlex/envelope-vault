package io.github.pedromalex.vault.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class AuditEntryTest {

    private static final ClientId CLIENT = new ClientId(UUID.fromString("00000000-0000-0000-0000-0000000000aa"));
    private static final Instant AT = Instant.parse("2027-01-11T10:00:00.123456Z");
    private static final ClientId SUBJECT = new ClientId(UUID.fromString("00000000-0000-0000-0000-0000000000bb"));
    private static final AuditMac PREVIOUS = new AuditMac(new byte[] {7, 7});
    private static final AuditEvent READ =
            AuditEvent.of(CLIENT, AuditOperation.READ, SecretPath.of("payments/key"), 3, AuditOutcome.ALLOWED);

    @Test
    void theMacInputIsAFixedUnambiguousEncodingOfEveryField() {
        byte[] input = AuditEntry.macInput(5, AT, READ, PREVIOUS);

        // Worked by hand from the layout documented on macInput.
        assertThat(HexFormat.of().formatHex(input)).isEqualTo(
                "01"                                     // format
                        + "0000000000000005"             // sequence
                        + "000664c85e642a40"             // microseconds since the epoch
                        + "0000000000000000" + "00000000000000aa" // client
                        + "00000004" + "52454144"        // "READ"
                        + "01" + "0000000c" + "7061796d656e74732f6b6579" // present, "payments/key"
                        + "01" + "00000003"              // present, version 3
                        + "00"                           // no subject client
                        + "00"                           // no policy
                        + "00000007" + "414c4c4f574544"  // "ALLOWED"
                        + "00000002" + "0707");          // previous MAC
    }

    @Test
    void anAdminEventEncodesTheClientItActedOnAndThePolicy() {
        AuditEvent grant = AuditEvent.admin(CLIENT, AuditOperation.GRANT_POLICY, SUBJECT,
                PathPolicy.parse("payments/*"), AuditOutcome.ALLOWED);

        byte[] input = AuditEntry.macInput(5, AT, grant, PREVIOUS);

        assertThat(HexFormat.of().formatHex(input)).isEqualTo(
                "01" + "0000000000000005" + "000664c85e642a40"
                        + "0000000000000000" + "00000000000000aa"                // acting client
                        + "0000000c" + "4752414e545f504f4c494359"              // "GRANT_POLICY"
                        + "00"                                                  // no path
                        + "00"                                                  // no version
                        + "01" + "0000000000000000" + "00000000000000bb"      // present, subject client
                        + "01" + "0000000a" + "7061796d656e74732f2a"          // present, "payments/*"
                        + "00000007" + "414c4c4f574544"
                        + "00000002" + "0707");
    }

    /** ADR-0005: a refused login by a key that matched nobody fits the same layout, with the nil UUID as client. */
    @Test
    void aRefusedLoginOfAnUnknownClientEncodesTheNilUuidInTheSameLayout() {
        AuditEvent refused = AuditEvent.sessionRefused(ClientId.UNKNOWN);

        byte[] input = AuditEntry.macInput(5, AT, refused, PREVIOUS);

        assertThat(HexFormat.of().formatHex(input)).isEqualTo(
                "01" + "0000000000000005" + "000664c85e642a40"
                        + "0000000000000000" + "0000000000000000"                // unknown client
                        + "0000000c" + "4f50454e5f53455353494f4e"              // "OPEN_SESSION"
                        + "00" + "00" + "00" + "00"                            // no path, version, subject, policy
                        + "00000006" + "44454e494544"                          // "DENIED"
                        + "00000002" + "0707");
    }

    @Test
    void everyFieldChangesTheMacInput() {
        byte[] base = AuditEntry.macInput(5, AT, READ, PREVIOUS);
        List<byte[]> variants = List.of(
                AuditEntry.macInput(6, AT, READ, PREVIOUS),
                AuditEntry.macInput(5, AT.plusNanos(1_000), READ, PREVIOUS),
                AuditEntry.macInput(5, AT, AuditEvent.of(ClientId.newId(), AuditOperation.READ,
                        SecretPath.of("payments/key"), 3, AuditOutcome.ALLOWED), PREVIOUS),
                AuditEntry.macInput(5, AT, AuditEvent.of(CLIENT, AuditOperation.WRITE,
                        SecretPath.of("payments/key"), 3, AuditOutcome.ALLOWED), PREVIOUS),
                AuditEntry.macInput(5, AT, AuditEvent.of(CLIENT, AuditOperation.READ,
                        SecretPath.of("payments/other"), 3, AuditOutcome.ALLOWED), PREVIOUS),
                AuditEntry.macInput(5, AT, AuditEvent.of(CLIENT, AuditOperation.READ,
                        SecretPath.of("payments/key"), 4, AuditOutcome.ALLOWED), PREVIOUS),
                AuditEntry.macInput(5, AT, AuditEvent.of(CLIENT, AuditOperation.READ,
                        SecretPath.of("payments/key"), null, AuditOutcome.ALLOWED), PREVIOUS),
                AuditEntry.macInput(5, AT, AuditEvent.of(CLIENT, AuditOperation.READ,
                        null, 3, AuditOutcome.ALLOWED), PREVIOUS),
                AuditEntry.macInput(5, AT, AuditEvent.of(CLIENT, AuditOperation.READ,
                        SecretPath.of("payments/key"), 3, AuditOutcome.DENIED), PREVIOUS),
                AuditEntry.macInput(5, AT, READ, new AuditMac(new byte[] {7, 8})),
                AuditEntry.macInput(5, AT, new AuditEvent(CLIENT, AuditOperation.READ,
                        Optional.of(SecretPath.of("payments/key")), Optional.of(3),
                        Optional.of(SUBJECT), Optional.empty(), AuditOutcome.ALLOWED), PREVIOUS),
                AuditEntry.macInput(5, AT, new AuditEvent(CLIENT, AuditOperation.READ,
                        Optional.of(SecretPath.of("payments/key")), Optional.of(3),
                        Optional.empty(), Optional.of(PathPolicy.parse("payments/*")),
                        AuditOutcome.ALLOWED), PREVIOUS));

        assertThat(variants).allSatisfy(variant -> assertThat(variant).isNotEqualTo(base));
    }

    @Test
    void theTimeIsKeptToTheMicrosecondTheDatabaseStores() {
        assertThatThrownBy(() -> new AuditEntry(1, AT.plusNanos(1), READ, AuditMac.INITIAL, PREVIOUS))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void theChainStartsAtSequenceZeroWithTheFixedInitialMac() {
        AuditChainHead head = AuditChainHead.empty();

        assertThat(head.sequence()).isZero();
        assertThat(head.mac()).isEqualTo(AuditMac.INITIAL);
        assertThat(AuditMac.INITIAL.bytes()).hasSize(32).containsOnly(0);
    }

    @Test
    void aMacIsComparedByValueAndCopiedDefensively() {
        byte[] bytes = {1, 2, 3};
        AuditMac mac = new AuditMac(bytes);
        bytes[0] = 9;

        assertThat(mac).isEqualTo(new AuditMac(new byte[] {1, 2, 3}));
        mac.bytes()[1] = 9;
        assertThat(mac.bytes()).containsExactly(1, 2, 3);
    }
}
