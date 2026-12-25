package io.github.pedromalex.vault.adapters.out.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.pedromalex.vault.domain.AuditKeyset;
import io.github.pedromalex.vault.domain.AuditMac;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.support.TestKeysets;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

/** ADR-0004: the MAC depends on the input and on a key that is not in the database. */
class TinkAuditMacsTest {

    private static final byte[] INPUT = "entry".getBytes(StandardCharsets.UTF_8);

    private final String keysetJson = TestKeysets.newAuditKeysetJson();
    private final TinkAuditMacs macs = new TinkAuditMacs(keyset(keysetJson));

    @Test
    void theSameInputAndKeyGiveTheSameMac() {
        AuditMac again = new TinkAuditMacs(keyset(keysetJson)).compute(INPUT);

        assertThat(macs.compute(INPUT)).isEqualTo(again);
    }

    @Test
    void aDifferentInputGivesADifferentMac() {
        assertThat(macs.compute(INPUT)).isNotEqualTo(macs.compute("entrY".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void withoutTheKeyTheMacCannotBeReproduced() {
        TinkAuditMacs otherKey = new TinkAuditMacs(keyset(TestKeysets.newAuditKeysetJson()));

        assertThat(otherKey.compute(INPUT)).isNotEqualTo(macs.compute(INPUT));
    }

    @Test
    void theMacNamesItsKeyAndCarriesAFullTag() {
        // Tink prefix: one version byte and the 4-byte key id, then the 32-byte HMAC-SHA256 tag.
        assertThat(macs.compute(INPUT).bytes()).hasSize(5 + 32);
    }

    @Test
    void itsOwnMacOverTheSameInputVerifies() {
        assertThat(macs.verify(INPUT, macs.compute(INPUT))).isTrue();
    }

    @Test
    void aMacOverAnotherInputOrAlteredDoesNotVerify() {
        byte[] altered = macs.compute(INPUT).bytes();
        altered[altered.length - 1] ^= 1;

        assertThat(macs.verify("entrY".getBytes(StandardCharsets.UTF_8), macs.compute(INPUT))).isFalse();
        assertThat(macs.verify(INPUT, new AuditMac(altered))).isFalse();
        assertThat(macs.verify(INPUT, new AuditMac(new byte[32]))).isFalse();
    }

    @Test
    void aMacMadeWithoutTheAuditKeyDoesNotVerify() {
        TinkAuditMacs otherKey = new TinkAuditMacs(keyset(TestKeysets.newAuditKeysetJson()));

        assertThat(macs.verify(INPUT, otherKey.compute(INPUT))).isFalse();
    }

    private static AuditKeyset keyset(String json) {
        return new AuditKeyset(SensitiveValue.ofUtf8(json));
    }
}
