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
import org.junit.jupiter.api.Test;

class ListAndDeleteSecretsTest {

    private static final AuthenticatedClient CALLER = Fakes.policies("payments/*", "payments-old/*", "hr/*", "nothing/*");

    private final Fakes.Repository repository = new Fakes.Repository();
    private final Fakes.Cipher cipher = new Fakes.Cipher();
    private final Fakes.Wrapper wrapper = new Fakes.Wrapper();
    private final StoreSecret store = new StoreSecret(repository, cipher, wrapper, Fakes.auditTrail());
    private final ReadSecret read = new ReadSecret(repository, cipher, wrapper, Fakes.auditTrail());
    private final ListSecrets list = new ListSecrets(repository, Fakes.auditTrail());
    private final DeleteSecret delete = new DeleteSecret(repository, Fakes.auditTrail());

    @BeforeEach
    void someSecrets() {
        store(SecretPath.of("payments/stripe-key"), "a");
        store(SecretPath.of("payments/stripe-key"), "b");
        store(SecretPath.of("payments-old/root"), "c");
        store(SecretPath.of("hr/salaries"), "d");
    }

    private void store(SecretPath path, String value) {
        store.store(CALLER, path, SensitiveValue.ofUtf8(value));
    }

    @Test
    void listsPathsAndVersionNumbersUnderAPrefix() {
        List<SecretSummary> listed = list.list(CALLER, Optional.of(SecretPath.of("payments")));

        assertThat(listed).containsExactly(new SecretSummary(SecretPath.of("payments/stripe-key"), List.of(1, 2)));
    }

    @Test
    void listsEverythingWithoutAPrefix() {
        assertThat(list.list(CALLER, Optional.empty())).extracting(summary -> summary.path().value())
                .containsExactly("hr/salaries", "payments-old/root", "payments/stripe-key");
    }

    @Test
    void deletingRemovesEveryVersion() {
        delete.delete(CALLER, SecretPath.of("payments/stripe-key"));

        assertThatThrownBy(() -> read.read(CALLER, SecretPath.of("payments/stripe-key")))
                .isInstanceOf(SecretNotFoundException.class);
        assertThatThrownBy(() -> read.read(CALLER, SecretPath.of("payments/stripe-key"), 1))
                .isInstanceOf(SecretNotFoundException.class);
        assertThat(list.list(CALLER, Optional.of(SecretPath.of("payments")))).isEmpty();
    }

    @Test
    void deletingAMissingSecretIsNotFound() {
        assertThatThrownBy(() -> delete.delete(CALLER, SecretPath.of("nothing/here")))
                .isInstanceOf(SecretNotFoundException.class);
    }

    @Test
    void storingAgainAfterDeleteStartsANewSecretAtVersionOne() {
        delete.delete(CALLER, SecretPath.of("hr/salaries"));

        assertThat(store.store(CALLER, SecretPath.of("hr/salaries"), SensitiveValue.ofUtf8("e")).version()).isEqualTo(1);
    }
}
