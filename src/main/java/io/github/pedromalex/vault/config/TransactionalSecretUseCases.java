package io.github.pedromalex.vault.config;

import io.github.pedromalex.vault.application.AuditTrail;
import io.github.pedromalex.vault.application.AuthenticatedClient;
import io.github.pedromalex.vault.application.DeleteSecret;
import io.github.pedromalex.vault.application.ListSecrets;
import io.github.pedromalex.vault.application.ReadSecret;
import io.github.pedromalex.vault.application.StoreSecret;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretSummary;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.ValueCipher;
import java.util.List;
import java.util.Optional;

/**
 * The secret use cases, each call wrapped in a transaction together with its audit entry (ADR-0004). They
 * extend the use cases instead of adding an interface to each, so the application layer stays plain Java
 * without Spring (ADR-0003), and the controllers keep depending on the use case types.
 */
final class TransactionalSecretUseCases {

    private TransactionalSecretUseCases() {
    }

    static final class Read extends ReadSecret {

        private final AuditedTransactions transactions;

        Read(SecretRepository repository, ValueCipher cipher, DataKeyWrapper wrapper, AuditTrail audit,
                AuditedTransactions transactions) {
            super(repository, cipher, wrapper, audit);
            this.transactions = transactions;
        }

        @Override
        public Revealed read(AuthenticatedClient caller, SecretPath path) {
            return transactions.run(() -> super.read(caller, path));
        }

        @Override
        public Revealed read(AuthenticatedClient caller, SecretPath path, int version) {
            return transactions.run(() -> super.read(caller, path, version));
        }
    }

    static final class Store extends StoreSecret {

        private final AuditedTransactions transactions;

        Store(SecretRepository repository, ValueCipher cipher, DataKeyWrapper wrapper, AuditTrail audit,
                AuditedTransactions transactions) {
            super(repository, cipher, wrapper, audit);
            this.transactions = transactions;
        }

        @Override
        public Stored store(AuthenticatedClient caller, SecretPath path, SensitiveValue value) {
            return transactions.run(() -> super.store(caller, path, value));
        }
    }

    static final class Listing extends ListSecrets {

        private final AuditedTransactions transactions;

        Listing(SecretRepository repository, AuditTrail audit, AuditedTransactions transactions) {
            super(repository, audit);
            this.transactions = transactions;
        }

        @Override
        public List<SecretSummary> list(AuthenticatedClient caller, Optional<SecretPath> prefix) {
            return transactions.run(() -> super.list(caller, prefix));
        }
    }

    static final class Delete extends DeleteSecret {

        private final AuditedTransactions transactions;

        Delete(SecretRepository repository, AuditTrail audit, AuditedTransactions transactions) {
            super(repository, audit);
            this.transactions = transactions;
        }

        @Override
        public void delete(AuthenticatedClient caller, SecretPath path) {
            transactions.run(() -> super.delete(caller, path));
        }
    }
}
