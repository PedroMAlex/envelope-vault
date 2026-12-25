package io.github.pedromalex.vault.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class SecretPathTest {

    @ParameterizedTest
    @ValueSource(strings = {"payments/stripe-key", "db", "a/b/c", "team_1/api.key", "A-Z/0-9"})
    void acceptsSegmentsOfLettersDigitsDotsDashesAndUnderscores(String path) {
        assertThat(SecretPath.of(path).value()).isEqualTo(path);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {
        "  ", "/payments", "payments/", "payments//key", "payments/../admin", "../admin", "payments/./key", ".",
        "pay ments/key", "payments\\key", "payments/key%2F", "payments/ключ", "payments/key\u0000"})
    void rejectsAmbiguousOrUnsafePaths(String path) {
        assertThatThrownBy(() -> SecretPath.of(path)).isInstanceOf(InvalidSecretPathException.class);
    }

    @Test
    void rejectsPathsLongerThan256Characters() {
        String tooLong = "a/".repeat(128) + "a";

        assertThatThrownBy(() -> SecretPath.of(tooLong)).isInstanceOf(InvalidSecretPathException.class);
    }

    @Test
    void isCaseSensitive() {
        assertThat(SecretPath.of("Payments/key")).isNotEqualTo(SecretPath.of("payments/key"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"payments/stripe-key", "payments/a/b", "payments"})
    void isWithinAPrefixWhenItsFirstSegmentsMatch(String path) {
        assertThat(SecretPath.of(path).isWithin(SecretPath.of("payments"))).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"payments-old/key", "paymentsx", "pay/ments", "other/payments"})
    void isNotWithinAPrefixThatOnlyMatchesAsText(String path) {
        assertThat(SecretPath.of(path).isWithin(SecretPath.of("payments"))).isFalse();
    }

    @Test
    void underscoreInAPrefixIsALiteralCharacter() {
        assertThat(SecretPath.of("teamX1/key").isWithin(SecretPath.of("team_1"))).isFalse();
        assertThat(SecretPath.of("team_1/key").isWithin(SecretPath.of("team_1"))).isTrue();
    }

    @Test
    void rejectionMessageDoesNotEchoTheInput() {
        assertThatThrownBy(() -> SecretPath.of("<script>/..")).hasMessageNotContaining("<script>");
    }
}
