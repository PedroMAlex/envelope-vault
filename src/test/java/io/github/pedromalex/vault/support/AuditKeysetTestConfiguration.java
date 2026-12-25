package io.github.pedromalex.vault.support;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.test.context.DynamicPropertyRegistrar;

/**
 * Gives every integration test context an audit keyset with permission 0400, generated for the run and deleted
 * when the JVM exits. The keyset is exposed through {@link #KEYSET_JSON} so tests can check the chain's MACs
 * on their own.
 */
@TestConfiguration(proxyBeanMethods = false)
public class AuditKeysetTestConfiguration {

    /** One keyset per test JVM; every context that starts in the run reads it from its own file. */
    public static final String KEYSET_JSON = TestKeysets.newAuditKeysetJson();

    @Bean
    static DynamicPropertyRegistrar auditKeysetPath() {
        try {
            Path dir = Files.createTempDirectory("envelope-vault-audit");
            dir.toFile().deleteOnExit();
            Path file = TestKeysets.writeAuditKeyset(dir, KEYSET_JSON);
            file.toFile().deleteOnExit();
            return registry -> registry.add("VAULT_AUDIT_KEYSET_PATH", file::toString);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
