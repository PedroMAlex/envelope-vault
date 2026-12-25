package io.github.pedromalex.vault.config;

import io.github.pedromalex.vault.adapters.out.crypto.TinkDataKeyWrapper;
import io.github.pedromalex.vault.adapters.out.crypto.TinkValueCipher;
import io.github.pedromalex.vault.adapters.out.persistence.JdbcSecretRepository;
import io.github.pedromalex.vault.application.DeleteSecret;
import io.github.pedromalex.vault.application.ListSecrets;
import io.github.pedromalex.vault.application.ReadSecret;
import io.github.pedromalex.vault.application.StoreSecret;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.MasterKeyProvider;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.ValueCipher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * Wires the secret use cases to their adapters. Only domain types cross this class: the master
 * keyset reaches the crypto adapter as a {@code MasterKeyset}, never as a Tink type (ADR-0003, rule 6).
 */
@Configuration(proxyBeanMethods = false)
public class SecretsConfiguration {

    @Bean
    SecretRepository secretRepository(JdbcClient jdbc) {
        return new JdbcSecretRepository(jdbc);
    }

    @Bean
    ValueCipher valueCipher() {
        return new TinkValueCipher();
    }

    @Bean
    DataKeyWrapper dataKeyWrapper(MasterKeyProvider masterKeyProvider) {
        return new TinkDataKeyWrapper(masterKeyProvider.current());
    }

    @Bean
    StoreSecret storeSecret(SecretRepository repository, ValueCipher cipher, DataKeyWrapper wrapper) {
        return new StoreSecret(repository, cipher, wrapper);
    }

    @Bean
    ListSecrets listSecrets(SecretRepository repository) {
        return new ListSecrets(repository);
    }

    @Bean
    DeleteSecret deleteSecret(SecretRepository repository) {
        return new DeleteSecret(repository);
    }

    @Bean
    ReadSecret readSecret(SecretRepository repository, ValueCipher cipher, DataKeyWrapper wrapper) {
        return new ReadSecret(repository, cipher, wrapper);
    }
}
