package io.github.pedromalex.vault.support;

import com.zaxxer.hikari.HikariDataSource;
import io.github.pedromalex.vault.EnvelopeVaultApplication;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.sql.DataSource;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.Environment;

/**
 * Starts one more vault on the database and the keysets of a test's own context. A test closes it to stop or
 * restart the vault: the context of the test belongs to the test framework, which cannot have it closed under its
 * feet.
 */
public final class AnotherVault {

    private AnotherVault() {
    }

    /**
     * @param overrides properties that replace those of the test's context, such as another keyset path or batch
     *                  size; passed as command line arguments, the only source that wins over application.properties
     */
    public static ConfigurableApplicationContext start(DataSource dataSource, Environment environment,
            Map<String, Object> overrides) {
        HikariDataSource database = (HikariDataSource) dataSource;
        Map<String, Object> properties = new HashMap<>();
        properties.put("server.port", "0");
        properties.put("VAULT_DB_URL", database.getJdbcUrl());
        properties.put("VAULT_DB_USER", database.getUsername());
        properties.put("VAULT_DB_PASSWORD", database.getPassword());
        for (String path : List.of("VAULT_MASTER_KEYSET_PATH", "VAULT_AUDIT_KEYSET_PATH", "VAULT_BOOTSTRAP_TOKEN_PATH")) {
            properties.put(path, environment.getRequiredProperty(path));
        }
        String[] arguments = overrides.entrySet().stream()
                .map(entry -> "--" + entry.getKey() + "=" + entry.getValue())
                .toArray(String[]::new);
        return new SpringApplicationBuilder(EnvelopeVaultApplication.class).properties(properties).run(arguments);
    }
}
