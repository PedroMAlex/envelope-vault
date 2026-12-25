package io.github.pedromalex.vault.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class ClientNameTest {

    @ParameterizedTest
    @ValueSource(strings = {"billing", "payroll-service", "team_1.api", "A"})
    void acceptsLettersDigitsDotsDashesAndUnderscores(String name) {
        assertThat(ClientName.of(name).value()).isEqualTo(name);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "billing service", "<script>", "café", "a/b"})
    void rejectsAnythingElse(String name) {
        assertThatThrownBy(() -> ClientName.of(name)).isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @ValueSource(ints = {65, 200})
    void rejectsNamesLongerThan64Characters(int length) {
        assertThatThrownBy(() -> ClientName.of("a".repeat(length))).isInstanceOf(IllegalArgumentException.class);
    }
}
