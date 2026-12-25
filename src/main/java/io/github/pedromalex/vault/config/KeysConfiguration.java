package io.github.pedromalex.vault.config;

import io.github.pedromalex.vault.adapters.out.keys.FileAuditKeyset;
import io.github.pedromalex.vault.adapters.out.keys.FileMasterKeyProvider;
import io.github.pedromalex.vault.domain.AuditKeyset;
import io.github.pedromalex.vault.domain.MasterKeyProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Loads the master keyset and the audit keyset while the application starts. The beans are singletons created
 * eagerly, so a missing or unsafe keyset stops the startup before any request is accepted (ADR-0002, ADR-0004).
 */
@Configuration(proxyBeanMethods = false)
public class KeysConfiguration {

    @Bean
    MasterKeyProvider masterKeyProvider(@Value("${VAULT_MASTER_KEYSET_PATH:}") String path) {
        return FileMasterKeyProvider.load(path);
    }

    @Bean
    AuditKeyset auditKeyset(@Value("${VAULT_AUDIT_KEYSET_PATH:}") String path) {
        return FileAuditKeyset.load(path);
    }
}
