package io.github.pedromalex.vault.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.application.AuditedRefusal;
import io.github.pedromalex.vault.application.RecordedRefusal;
import io.github.pedromalex.vault.domain.ClientNotFoundException;
import io.github.pedromalex.vault.domain.SecretNotFoundException;
import java.lang.reflect.Constructor;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.AbstractPlatformTransactionManager;
import org.springframework.transaction.support.DefaultTransactionStatus;
import org.springframework.transaction.support.TransactionTemplate;

/** ADR-0004: what a use case's transaction does with each way the call can end. */
class AuditedTransactionsTest {

    private final RecordingManager manager = new RecordingManager();
    private final AuditedTransactions transactions = new AuditedTransactions(new TransactionTemplate(manager));

    @Test
    void aCompletedCallCommitsAndReturnsItsResult() {
        assertThat(transactions.run(() -> "done")).isEqualTo("done");
        assertThat(manager.endings).containsExactly("commit");
    }

    @Test
    void aRecordedRefusalCommitsItsEntryAndIsThrownAfterwards() throws Exception {
        RecordedRefusal refusal = newRefusal();

        assertThatThrownBy(() -> transactions.run(() -> {
            throw refusal;
        })).isSameAs(refusal);
        assertThat(manager.endings).containsExactly("commit");
    }

    @Test
    void aPlainNotFoundRollsBackBecauseNothingSaysItsEntryWasWritten() {
        assertThatThrownBy(() -> transactions.run(() -> {
            throw new SecretNotFoundException();
        })).isInstanceOf(SecretNotFoundException.class);
        assertThat(manager.endings).containsExactly("rollback");
    }

    @Test
    void anyRefusalMarkedAsAuditedCommits() {
        MarkedRefusal refusal = new MarkedRefusal();

        assertThatThrownBy(() -> transactions.run(() -> {
            throw refusal;
        })).isSameAs(refusal);
        assertThat(manager.endings).containsExactly("commit");
    }

    @Test
    void anUnmarkedAdminRefusalRollsBack() {
        assertThatThrownBy(() -> transactions.run(() -> {
            throw new ClientNotFoundException();
        })).isInstanceOf(ClientNotFoundException.class);
        assertThat(manager.endings).containsExactly("rollback");
    }

    @Test
    void anyOtherFailureRollsBack() {
        assertThatThrownBy(() -> transactions.run(() -> {
            throw new IllegalStateException("audit write failed");
        })).hasMessage("audit write failed");
        assertThat(manager.endings).containsExactly("rollback");
    }

    @Test
    void aResultIsClosedWhenTheCommitFails() {
        manager.failCommit = true;
        Closeable result = new Closeable();

        assertThatThrownBy(() -> transactions.run(() -> result)).hasMessage("commit failed");
        assertThat(result.closed).isTrue();
    }

    /** Only SecretAccess may create one; the test reaches the constructor the way a framework would. */
    private static RecordedRefusal newRefusal() throws Exception {
        Constructor<RecordedRefusal> constructor = RecordedRefusal.class.getDeclaredConstructor();
        constructor.setAccessible(true);
        return constructor.newInstance();
    }

    /** Stands for the admin refusals of the application layer, whose classes this package cannot reach. */
    private static final class MarkedRefusal extends ClientNotFoundException implements AuditedRefusal {
    }

    private static final class Closeable implements AutoCloseable {

        boolean closed;

        @Override
        public void close() {
            closed = true;
        }
    }

    private static final class RecordingManager extends AbstractPlatformTransactionManager {

        final List<String> endings = new ArrayList<>();
        boolean failCommit;

        @Override
        protected Object doGetTransaction() {
            return new Object();
        }

        @Override
        protected void doBegin(Object transaction, TransactionDefinition definition) {
        }

        @Override
        protected void doCommit(DefaultTransactionStatus status) {
            if (failCommit) {
                throw new IllegalStateException("commit failed");
            }
            endings.add("commit");
        }

        @Override
        protected void doRollback(DefaultTransactionStatus status) {
            endings.add("rollback");
        }
    }
}
