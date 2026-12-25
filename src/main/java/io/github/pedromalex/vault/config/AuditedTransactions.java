package io.github.pedromalex.vault.config;

import io.github.pedromalex.vault.application.AuditedRefusal;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Runs a use case and its audit entry in one transaction (ADR-0004): the operation happens if and only if its
 * entry is written. Any failure, including one writing the entry, rolls everything back.
 *
 * <p>One kind of exception commits instead: an {@link AuditedRefusal}, which the use cases throw only after
 * recording a refusal (denied or not found). That entry must stay: a refused attempt is exactly what the trail
 * is for. It is thrown on after the commit, so the caller still sees its usual answer.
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
                } catch (RuntimeException failure) {
                    if (failure instanceof AuditedRefusal) {
                        return new Outcome<>(null, failure);
                    }
                    throw failure;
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

    /** @param refused an exception marked {@link AuditedRefusal}, to throw after the commit */
    private record Outcome<T>(T result, RuntimeException refused) {
    }
}
