package io.github.pedromalex.vault.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.domain.SecretNotFoundException;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretSummary;
import io.github.pedromalex.vault.domain.SensitiveValue;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/** T4 and T9: a client acts only within its policies, and a forbidden path never reaches the repository. */
class PolicyEnforcementTest {

    private static final AuthenticatedClient EVERYTHING_HERE = Fakes.policies("payments/*", "payments-old/*", "hr/*");
    private static final AuthenticatedClient PAYMENTS = Fakes.policies("payments/*");
    private static final SecretPath FORBIDDEN = SecretPath.of("hr/salaries");

    private final Fakes.Repository repository = new Fakes.Repository();
    private final Fakes.Cipher cipher = new Fakes.Cipher();
    private final Fakes.Wrapper wrapper = new Fakes.Wrapper();
    private final StoreSecret store = new StoreSecret(repository, cipher, wrapper, Fakes.auditTrail());
    private final ReadSecret read = new ReadSecret(repository, cipher, wrapper, Fakes.auditTrail());
    private final ListSecrets list = new ListSecrets(repository, Fakes.auditTrail());
    private final DeleteSecret delete = new DeleteSecret(repository, Fakes.auditTrail());


    @BeforeEach
    void someSecrets() {
        for (String path : List.of("payments/stripe-key", "payments/a/b", "payments-old/root", "hr/salaries")) {
            store.store(EVERYTHING_HERE, SecretPath.of(path), SensitiveValue.ofUtf8("v"));
        }
        repository.calls = 0;
    }

    @Nested
    class AForbiddenPath {

        @Test
        void cannotBeReadInAnyVersion() {
            assertDeniedWithoutTouchingTheRepository(() -> read.read(PAYMENTS, FORBIDDEN));
            assertDeniedWithoutTouchingTheRepository(() -> read.read(PAYMENTS, FORBIDDEN, 1));
        }

        @Test
        void cannotBeWrittenAndNothingIsStored() {
            assertDeniedWithoutTouchingTheRepository(
                    () -> store.store(PAYMENTS, SecretPath.of("hr/planted"), SensitiveValue.ofUtf8("v")));
            assertThat(repository.findLatest(SecretPath.of("hr/planted"))).isEmpty();
        }

        @Test
        void cannotBeDeletedAndTheSecretSurvives() {
            assertDeniedWithoutTouchingTheRepository(() -> delete.delete(PAYMENTS, FORBIDDEN));
            assertThat(repository.findLatest(FORBIDDEN)).isPresent();
        }

        @Test
        void failsExactlyLikeAMissingSecret() {
            Throwable forbidden = catchThrowable(() -> read.read(PAYMENTS, FORBIDDEN));
            Throwable missing = catchThrowable(() -> read.read(PAYMENTS, SecretPath.of("payments/nothing")));

            assertThat(forbidden).isExactlyInstanceOf(missing.getClass()).hasMessage(missing.getMessage());
        }

        @Test
        void includesTheSiblingThatSharesThePrefixText() {
            assertDeniedWithoutTouchingTheRepository(() -> read.read(PAYMENTS, SecretPath.of("payments-old/root")));
        }

        @Test
        void includesThePolicyPrefixItself() {
            assertDeniedWithoutTouchingTheRepository(() -> read.read(PAYMENTS, SecretPath.of("payments")));
        }
    }

    @Test
    void aClientWithoutPoliciesAccessesNothing() {
        AuthenticatedClient none = Fakes.policies();

        assertDeniedWithoutTouchingTheRepository(() -> read.read(none, SecretPath.of("payments/stripe-key")));
        assertDeniedWithoutTouchingTheRepository(
                () -> store.store(none, SecretPath.of("payments/new"), SensitiveValue.ofUtf8("v")));
        assertDeniedWithoutTouchingTheRepository(() -> delete.delete(none, SecretPath.of("payments/stripe-key")));
        assertThat(list.list(none, Optional.empty())).isEmpty();
        assertThat(repository.calls).isZero();
    }

    @Test
    void aPermittedPathWorksAtAnyDepth() {
        assertThat(read.read(PAYMENTS, SecretPath.of("payments/a/b")).version()).isEqualTo(1);
        assertThat(store.store(PAYMENTS, SecretPath.of("payments/stripe-key"), SensitiveValue.ofUtf8("w")).version())
                .isEqualTo(2);
        delete.delete(PAYMENTS, SecretPath.of("payments/a/b"));
        assertThat(repository.findLatest(SecretPath.of("payments/a/b"))).isEmpty();
    }

    @Nested
    class TheListing {

        @Test
        void withoutAPrefixShowsOnlyPathsWithinThePolicies() {
            assertThat(paths(list.list(PAYMENTS, Optional.empty())))
                    .containsExactly("payments/a/b", "payments/stripe-key");
        }

        @Test
        void underAPrefixInsideAPolicyShowsThatPartOnly() {
            assertThat(paths(list.list(PAYMENTS, Optional.of(SecretPath.of("payments/a")))))
                    .containsExactly("payments/a/b");
        }

        @Test
        void underAPrefixAboveAPolicyShowsOnlyThePolicyPart() {
            AuthenticatedClient narrow = Fakes.policies("hr/team/*");
            store.store(EVERYTHING_HERE, SecretPath.of("hr/team/alice"), SensitiveValue.ofUtf8("v"));

            assertThat(paths(list.list(narrow, Optional.of(SecretPath.of("hr")))))
                    .containsExactly("hr/team/alice");
        }

        @Test
        void underAForbiddenPrefixIsEmptyWithoutTouchingTheRepository() {
            assertThat(list.list(PAYMENTS, Optional.of(SecretPath.of("hr")))).isEmpty();
            assertThat(list.list(PAYMENTS, Optional.of(SecretPath.of("payments-old")))).isEmpty();
            assertThat(repository.calls).isZero();
        }

        @Test
        void overlappingPoliciesListEachPathOnce() {
            AuthenticatedClient overlapping = Fakes.policies("payments/*", "payments/a/*");

            assertThat(paths(list.list(overlapping, Optional.empty())))
                    .containsExactly("payments/a/b", "payments/stripe-key");
        }

        private static List<String> paths(List<SecretSummary> summaries) {
            return summaries.stream().map(summary -> summary.path().value()).toList();
        }
    }

    private void assertDeniedWithoutTouchingTheRepository(Executable action) {
        int before = repository.calls;
        assertThatThrownBy(action::execute).isInstanceOf(SecretNotFoundException.class);
        assertThat(repository.calls).as("repository calls").isEqualTo(before);
    }

    private static Throwable catchThrowable(Executable action) {
        try {
            action.execute();
        } catch (Throwable t) {
            return t;
        }
        throw new AssertionError("expected a failure");
    }
}
