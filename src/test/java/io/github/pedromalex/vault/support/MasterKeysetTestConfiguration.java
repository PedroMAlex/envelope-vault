package io.github.pedromalex.vault.support;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.test.context.DynamicPropertyRegistrar;

/**
 * Gives every integration test context a fresh master keyset with permission 0400, generated when the
 * context starts and deleted when the JVM exits.
 */
@TestConfiguration(proxyBeanMethods = false)
class MasterKeysetTestConfiguration {

    @Bean
    static DynamicPropertyRegistrar masterKeysetPath() {
        Path file = TestKeysets.writeMasterKeyset(temporaryDirectory());
        file.toFile().deleteOnExit();
        return registry -> registry.add("VAULT_MASTER_KEYSET_PATH", file::toString);
    }

    private static Path temporaryDirectory() {
        try {
            Path dir = Files.createTempDirectory("envelope-vault-keys");
            dir.toFile().deleteOnExit();
            return dir;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
