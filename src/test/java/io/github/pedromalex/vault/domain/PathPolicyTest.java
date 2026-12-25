package io.github.pedromalex.vault.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Set;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;

class PathPolicyTest {

    private static final PathPolicy PAYMENTS = PathPolicy.parse("payments/*");

    @ParameterizedTest
    @ValueSource(strings = {"payments/x", "payments/a/b"})
    void coversEveryPathUnderThePrefix(String path) {
        assertThat(PAYMENTS.covers(SecretPath.of(path))).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"payments", "payments-old/x", "paymentsx/y", "Payments/x", "hr/payments/x"})
    void coversNothingElse(String path) {
        assertThat(PAYMENTS.covers(SecretPath.of(path))).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"payments", "payments/", "payments*", "*", "/*", "payments/*/x", "payments/../*",
            "payments//*", "a b/*", ""})
    void acceptsOnlyAValidPathFollowedBySlashStar(String raw) {
        assertThatThrownBy(() -> PathPolicy.parse(raw)).isInstanceOf(InvalidPathPolicyException.class);
    }

    @Test
    void printsAsWritten() {
        assertThat(PathPolicy.parse("team_1/db/*")).hasToString("team_1/db/*");
    }

    @Test
    void aClientWithoutPoliciesIsPermittedNothing() {
        assertThat(ClientPolicies.none().permits(SecretPath.of("payments/x"))).isFalse();
    }

    @Test
    void aClientIsPermittedWhatAnyOfItsPoliciesCovers() {
        ClientPolicies policies = new ClientPolicies(Set.of(PAYMENTS, PathPolicy.parse("hr/team/*")));

        assertThat(policies.permits(SecretPath.of("payments/stripe-key"))).isTrue();
        assertThat(policies.permits(SecretPath.of("hr/team/alice"))).isTrue();
        assertThat(policies.permits(SecretPath.of("hr/salaries"))).isFalse();
    }
}
