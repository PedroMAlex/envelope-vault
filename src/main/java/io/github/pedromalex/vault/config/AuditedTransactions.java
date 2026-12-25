package io.github.pedromalex.vault.config;

import io.github.pedromalex.vault.domain.SecretNotFoundException;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Runs a use case and its audit entry in one transaction (ADR-0004): the operation happens if and only if its
 * entry is written. Any failure, including one writing the entry, rolls everything back.
 *
 * <p>One exception commits instead: {@link SecretNotFoundException}. The use cases throw it only after
 * recording the refusal (denied or not found), and that entry must stay: a refused attempt is exactly what the
 * trail is for. It is thrown on after the commit, so the caller still sees its 404.
 */
final class AuditedTransactions {

    private final TransactionTemplate transactions;

    AuditedTransactions(TransactionTemplate transactions) {
        this.transactions = transactions;
    }

    <T> T run(Supplier<T> work) {
        AtomicReference<T> produced = new AtomicReference<>();
        Outcome<T> outcome;
        try {
            outcome = transactions.execute(status -> {
                try {
                    T result = work.get();
                    produced.set(result);
                    return new Outcome<>(result, null);
                } catch (SecretNotFoundException refused) {
                    return new Outcome<>(null, refused);
                }
            });
        } catch (RuntimeException commitOrWorkFailed) {
            // A revealed secret whose read could not be committed must not reach the caller, nor linger.
            closeIfPossible(produced.get());
            throw commitOrWorkFailed;
        }
        if (outcome.refused() != null) {
            throw outcome.refused();
        }
        return outcome.result();
    }

    void run(Runnable work) {
        run(() -> {
            work.run();
            return null;
        });
    }

    private static void closeIfPossible(Object result) {
        if (result instanceof AutoCloseable closeable) {
            try {
                closeable.close();
            } catch (Exception ignored) {
                // Closing only wipes memory; the original failure is the one to report.
            }
        }
    }

    private record Outcome<T>(T result, SecretNotFoundException refused) {
    }
}
