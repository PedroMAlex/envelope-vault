package io.github.pedromalex.vault.support;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.HexFormat;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.test.context.DynamicPropertyRegistrar;

/**
 * Gives the integration test context a bootstrap token file, generated for the run. The token is
 * exposed through {@link #TOKEN} so tests can perform the bootstrap.
 */
@TestConfiguration(proxyBeanMethods = false)
public class BootstrapTokenTestConfiguration {

    /** One token per test JVM; every context that starts in the run reads it from its own file. */
    public static final String TOKEN = HexFormat.of().formatHex(randomBytes());

    @Bean
    static DynamicPropertyRegistrar bootstrapTokenPath() {
        try {
            Path dir = Files.createTempDirectory("envelope-vault-bootstrap");
            dir.toFile().deleteOnExit();
            Path file = TestKeysets.writeFile(dir, TOKEN, "r--------");
            file.toFile().deleteOnExit();
            return registry -> registry.add("VAULT_BOOTSTRAP_TOKEN_PATH", file::toString);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static byte[] randomBytes() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }
}
