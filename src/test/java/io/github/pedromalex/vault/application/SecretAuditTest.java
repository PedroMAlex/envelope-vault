package io.github.pedromalex.vault.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.AuditOutcome;
import io.github.pedromalex.vault.domain.SecretNotFoundException;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SensitiveValue;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** T6: every secret operation, allowed or not, leaves exactly one entry, and none happens without it. */
class SecretAuditTest {

    private static final AuthenticatedClient CALLER = Fakes.policies("payments/*");
    private static final SecretPath KEY = SecretPath.of("payments/key");
    private static final SecretPath FORBIDDEN = SecretPath.of("hr/salaries");
    private static final SecretPath MISSING = SecretPath.of("payments/missing");

    private final Fakes.Repository repository = new Fakes.Repository();
    private final Fakes.Cipher cipher = new Fakes.Cipher();
    private final Fakes.Wrapper wrapper = new Fakes.Wrapper();
    private final Fakes.AuditChain chain = new Fakes.AuditChain();
    private final AuditTrail audit = Fakes.auditTrail(chain);
    private final StoreSecret store = new StoreSecret(repository, cipher, wrapper, audit);
    private final ReadSecret read = new ReadSecret(repository, cipher, wrapper, audit);
    private final ListSecrets list = new ListSecrets(repository, audit);
    private final DeleteSecret delete = new DeleteSecret(repository, audit);

    @Test
    void allowedOperationsAreRecordedWithTheVersionTheyTouched() {
        store.store(CALLER, KEY, SensitiveValue.ofUtf8("v1"));
        store.store(CALLER, KEY, SensitiveValue.ofUtf8("v2"));
        read.read(CALLER, KEY).close();
        read.read(CALLER, KEY, 1).close();
        list.list(CALLER, Optional.of(SecretPath.of("payments")));
        list.list(CALLER, Optional.empty());
        delete.delete(CALLER, KEY);

        assertThat(chain.events()).containsExactly(
                event(AuditOperation.WRITE, KEY, 1, AuditOutcome.ALLOWED),
                event(AuditOperation.WRITE, KEY, 2, AuditOutcome.ALLOWED),
                event(AuditOperation.READ, KEY, 2, AuditOutcome.ALLOWED),
                event(AuditOperation.READ, KEY, 1, AuditOutcome.ALLOWED),
                event(AuditOperation.LIST, SecretPath.of("payments"), null, AuditOutcome.ALLOWED),
                event(AuditOperation.LIST, null, null, AuditOutcome.ALLOWED),
                event(AuditOperation.DELETE, KEY, null, AuditOutcome.ALLOWED));
    }

    @Test
    void aForbiddenPathIsRecordedAsDeniedWhileTheCallerSeesNotFound() {
        assertThatThrownBy(() -> read.read(CALLER, FORBIDDEN)).isInstanceOf(SecretNotFoundException.class);
        assertThatThrownBy(() -> read.read(CALLER, FORBIDDEN, 2)).isInstanceOf(SecretNotFoundException.class);
        assertThatThrownBy(() -> store.store(CALLER, FORBIDDEN, SensitiveValue.ofUtf8("x")))
                .isInstanceOf(SecretNotFoundException.class);
        assertThatThrownBy(() -> delete.delete(CALLER, FORBIDDEN)).isInstanceOf(SecretNotFoundException.class);

        assertThat(chain.events()).containsExactly(
                event(AuditOperation.READ, FORBIDDEN, null, AuditOutcome.DENIED),
                event(AuditOperation.READ, FORBIDDEN, 2, AuditOutcome.DENIED),
                event(AuditOperation.WRITE, FORBIDDEN, null, AuditOutcome.DENIED),
                event(AuditOperation.DELETE, FORBIDDEN, null, AuditOutcome.DENIED));
        assertThat(repository.calls).isZero();
    }

    @Test
    void aMissingSecretIsRecordedAsNotFound() {
        store.store(CALLER, KEY, SensitiveValue.ofUtf8("v1"));

        assertThatThrownBy(() -> read.read(CALLER, MISSING)).isInstanceOf(SecretNotFoundException.class);
        assertThatThrownBy(() -> read.read(CALLER, KEY, 9)).isInstanceOf(SecretNotFoundException.class);
        assertThatThrownBy(() -> delete.delete(CALLER, MISSING)).isInstanceOf(SecretNotFoundException.class);

        assertThat(chain.events()).containsExactly(
                event(AuditOperation.WRITE, KEY, 1, AuditOutcome.ALLOWED),
                event(AuditOperation.READ, MISSING, null, AuditOutcome.NOT_FOUND),
                event(AuditOperation.READ, KEY, 9, AuditOutcome.NOT_FOUND),
                event(AuditOperation.DELETE, MISSING, null, AuditOutcome.NOT_FOUND));
    }

    @Test
    void whenTheEntryCannotBeWrittenTheReadFailsBeforeAnythingIsDecrypted() {
        store.store(CALLER, KEY, SensitiveValue.ofUtf8("v1"));
        chain.failNextAppend = true;

        assertThatThrownBy(() -> read.read(CALLER, KEY)).isInstanceOf(IllegalStateException.class);
        assertThat(wrapper.unwrappedKeys).isEmpty();
    }

    @Test
    void whenTheEntryCannotBeWrittenEveryOtherOperationFailsToo() {
        store.store(CALLER, KEY, SensitiveValue.ofUtf8("v1"));

        chain.failNextAppend = true;
        assertThatThrownBy(() -> store.store(CALLER, KEY, SensitiveValue.ofUtf8("v2")))
                .isInstanceOf(IllegalStateException.class);
        chain.failNextAppend = true;
        assertThatThrownBy(() -> list.list(CALLER, Optional.empty())).isInstanceOf(IllegalStateException.class);
        chain.failNextAppend = true;
        assertThatThrownBy(() -> delete.delete(CALLER, KEY)).isInstanceOf(IllegalStateException.class);
        chain.failNextAppend = true;
        assertThatThrownBy(() -> read.read(CALLER, FORBIDDEN)).isInstanceOf(IllegalStateException.class);
    }

    private static AuditEvent event(AuditOperation operation, SecretPath path, Integer version, AuditOutcome outcome) {
        return AuditEvent.of(CALLER.id(), operation, path, version, outcome);
    }
}
