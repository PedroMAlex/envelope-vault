package io.github.pedromalex.vault.config;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.pedromalex.vault.adapters.out.keys.InvalidMasterKeysetException;
import io.github.pedromalex.vault.domain.MasterKeyProvider;
import io.github.pedromalex.vault.support.TestKeysets;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class KeysConfigurationTest {

    private final ApplicationContextRunner context =
            new ApplicationContextRunner().withUserConfiguration(KeysConfiguration.class);

    @Test
    void startupFailsWithoutTheKeysetVariable() {
        context.run(started -> assertThat(started)
                .hasFailed()
                .getFailure()
                .rootCause()
                .isInstanceOf(InvalidMasterKeysetException.class)
                .hasMessageContaining("VAULT_MASTER_KEYSET_PATH"));
    }

    @Test
    void startupLoadsTheKeysetNamedByTheVariable(@TempDir Path dir) {
        Path keyset = TestKeysets.writeMasterKeyset(dir);

        context.withPropertyValues("VAULT_MASTER_KEYSET_PATH=" + keyset)
                .run(started -> assertThat(started).hasSingleBean(MasterKeyProvider.class));
    }
}
