package io.github.pedromalex.vault.config;

import io.github.pedromalex.vault.application.AuditConsoleAccess;
import io.github.pedromalex.vault.application.AuditTrail;
import io.github.pedromalex.vault.application.AuthenticatedClient;
import io.github.pedromalex.vault.application.BootstrapAdmin;
import io.github.pedromalex.vault.application.GrantPolicy;
import io.github.pedromalex.vault.application.IssuedClient;
import io.github.pedromalex.vault.application.RegisterClient;
import io.github.pedromalex.vault.application.RemovePolicy;
import io.github.pedromalex.vault.application.RevokeClient;
import io.github.pedromalex.vault.domain.BootstrapToken;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientRepository;
import io.github.pedromalex.vault.domain.ClientScope;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.PolicyRepository;
import io.github.pedromalex.vault.domain.SensitiveValue;
import java.security.SecureRandom;
import java.util.Optional;

/**
 * The admin use cases, each call wrapped in a transaction together with its audit entry (T6, ADR-0004), the
 * same way as {@link TransactionalSecretUseCases}.
 */
final class TransactionalAdminUseCases {

    private TransactionalAdminUseCases() {
    }

    static final class Bootstrap extends BootstrapAdmin {

        private final AuditedTransactions transactions;

        Bootstrap(BootstrapToken token, ClientRepository repository, SecureRandom random, AuditTrail audit,
                AuditedTransactions transactions) {
            super(token, repository, random, audit);
            this.transactions = transactions;
        }

        @Override
        public IssuedClient bootstrap(SensitiveValue presentedToken, ClientName name) {
            return transactions.run(() -> super.bootstrap(presentedToken, name));
        }
    }

    static final class Register extends RegisterClient {

        private final AuditedTransactions transactions;

        Register(ClientRepository repository, SecureRandom random, AuditTrail audit, AuditedTransactions transactions) {
            super(repository, random, audit);
            this.transactions = transactions;
        }

        @Override
        public IssuedClient register(AuthenticatedClient admin, ClientName name, ClientScope scope) {
            return transactions.run(() -> super.register(admin, name, scope));
        }
    }

    static final class Revoke extends RevokeClient {

        private final AuditedTransactions transactions;

        Revoke(ClientRepository repository, AuditTrail audit, AuditedTransactions transactions) {
            super(repository, audit);
            this.transactions = transactions;
        }

        @Override
        public void revoke(AuthenticatedClient admin, ClientId id) {
            transactions.run(() -> super.revoke(admin, id));
        }
    }

    static final class Grant extends GrantPolicy {

        private final AuditedTransactions transactions;

        Grant(PolicyRepository repository, AuditTrail audit, AuditedTransactions transactions) {
            super(repository, audit);
            this.transactions = transactions;
        }

        @Override
        public void grant(AuthenticatedClient admin, ClientId client, PathPolicy policy) {
            transactions.run(() -> super.grant(admin, client, policy));
        }
    }

    static final class Remove extends RemovePolicy {

        private final AuditedTransactions transactions;

        Remove(PolicyRepository repository, AuditTrail audit, AuditedTransactions transactions) {
            super(repository, audit);
            this.transactions = transactions;
        }

        @Override
        public void remove(AuthenticatedClient admin, ClientId client, PathPolicy policy) {
            transactions.run(() -> super.remove(admin, client, policy));
        }
    }

    /** Each console login, logout or refused login commits its entry alone, or throws and nothing is recorded. */
    static final class ConsoleAccess extends AuditConsoleAccess {

        private final AuditedTransactions transactions;

        ConsoleAccess(AuditTrail audit, AuditedTransactions transactions) {
            super(audit);
            this.transactions = transactions;
        }

        @Override
        public void loggedIn(ClientId admin) {
            transactions.run(() -> super.loggedIn(admin));
        }

        @Override
        public void loggedOut(ClientId admin) {
            transactions.run(() -> super.loggedOut(admin));
        }

        @Override
        public void sessionRefused(Optional<ClientId> client) {
            transactions.run(() -> super.sessionRefused(client));
        }
    }
}
