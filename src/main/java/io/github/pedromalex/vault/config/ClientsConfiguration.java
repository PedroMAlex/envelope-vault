package io.github.pedromalex.vault.config;

import io.github.pedromalex.vault.adapters.out.keys.FileBootstrapToken;
import io.github.pedromalex.vault.adapters.out.persistence.JdbcClientRepository;
import io.github.pedromalex.vault.adapters.out.persistence.JdbcPolicyRepository;
import io.github.pedromalex.vault.application.AuditConsoleAccess;
import io.github.pedromalex.vault.application.AuditTrail;
import io.github.pedromalex.vault.application.AuthenticateClient;
import io.github.pedromalex.vault.application.BootstrapAdmin;
import io.github.pedromalex.vault.application.GrantPolicy;
import io.github.pedromalex.vault.application.ListClients;
import io.github.pedromalex.vault.application.RegisterClient;
import io.github.pedromalex.vault.application.RemovePolicy;
import io.github.pedromalex.vault.application.RevokeClient;
import io.github.pedromalex.vault.domain.BootstrapToken;
import io.github.pedromalex.vault.domain.ClientRepository;
import io.github.pedromalex.vault.domain.PolicyRepository;
import java.security.SecureRandom;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * Wires client registration, authentication, revocation, path policies and the bootstrap. The admin use cases
 * are wrapped in a transaction with their audit entry ({@link TransactionalAdminUseCases}). The token file is
 * read while the application starts, so an unsafe file stops the startup (ADR-0002, fail closed).
 */
@Configuration(proxyBeanMethods = false)
public class ClientsConfiguration {

    @Bean
    SecureRandom secureRandom() {
        return new SecureRandom();
    }

    @Bean
    ClientRepository clientRepository(JdbcClient jdbc) {
        return new JdbcClientRepository(jdbc);
    }

    @Bean
    PolicyRepository policyRepository(JdbcClient jdbc) {
        return new JdbcPolicyRepository(jdbc);
    }

    @Bean
    BootstrapToken bootstrapToken(@Value("${VAULT_BOOTSTRAP_TOKEN_PATH:}") String path) {
        return FileBootstrapToken.load(path);
    }

    @Bean
    BootstrapAdmin bootstrapAdmin(BootstrapToken token, ClientRepository repository, SecureRandom random,
            AuditTrail audit, AuditedTransactions transactions) {
        return new TransactionalAdminUseCases.Bootstrap(token, repository, random, audit, transactions);
    }

    @Bean
    RegisterClient registerClient(ClientRepository repository, SecureRandom random, AuditTrail audit,
            AuditedTransactions transactions) {
        return new TransactionalAdminUseCases.Register(repository, random, audit, transactions);
    }

    @Bean
    AuthenticateClient authenticateClient(ClientRepository repository, PolicyRepository policies) {
        return new AuthenticateClient(repository, policies);
    }

    @Bean
    GrantPolicy grantPolicy(PolicyRepository policies, AuditTrail audit, AuditedTransactions transactions) {
        return new TransactionalAdminUseCases.Grant(policies, audit, transactions);
    }

    @Bean
    RemovePolicy removePolicy(PolicyRepository policies, AuditTrail audit, AuditedTransactions transactions) {
        return new TransactionalAdminUseCases.Remove(policies, audit, transactions);
    }

    @Bean
    RevokeClient revokeClient(ClientRepository repository, AuditTrail audit, AuditedTransactions transactions) {
        return new TransactionalAdminUseCases.Revoke(repository, audit, transactions);
    }

    @Bean
    AuditConsoleAccess auditConsoleAccess(AuditTrail audit, AuditedTransactions transactions) {
        return new TransactionalAdminUseCases.ConsoleAccess(audit, transactions);
    }

    // A single read with no audit entry, so it needs no transaction of its own.
    @Bean
    ListClients listClients(ClientRepository repository) {
        return new ListClients(repository);
    }
}
