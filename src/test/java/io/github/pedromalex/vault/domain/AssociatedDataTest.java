package io.github.pedromalex.vault.domain;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.UUID;
import org.junit.jupiter.api.Test;

class AssociatedDataTest {

    private static final UUID ID = UUID.fromString("3f1c9a52-7b1e-4d3a-9c2f-5e8b0a6d4c21");

    @Test
    void isTheSecretIdAndVersionSeparatedByAColon() {
        AssociatedData aad = AssociatedData.of(new SecretId(ID), 3);

        assertThat(aad.bytes()).isEqualTo("3f1c9a52-7b1e-4d3a-9c2f-5e8b0a6d4c21:3".getBytes(UTF_8));
    }

    @Test
    void differsForAnotherVersionOfTheSameSecret() {
        assertThat(AssociatedData.of(new SecretId(ID), 1).bytes())
                .isNotEqualTo(AssociatedData.of(new SecretId(ID), 2).bytes());
    }

    @Test
    void rejectsVersionsBelowOne() {
        assertThatThrownBy(() -> AssociatedData.of(new SecretId(ID), 0)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void returnsACopySoCallersCannotChangeIt() {
        AssociatedData aad = AssociatedData.of(new SecretId(ID), 1);

        aad.bytes()[0] = 'X';

        assertThat(aad.bytes()[0]).isEqualTo((byte) '3');
    }
}
