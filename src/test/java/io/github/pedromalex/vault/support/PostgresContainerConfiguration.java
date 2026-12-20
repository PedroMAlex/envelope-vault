package io.github.pedromalex.vault.support;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * The PostgreSQL that integration tests run against: the same major version as docker-compose and
 * production, so migrations and SQL behave the same. {@link ServiceConnection} points the datasource
 * at the container, overriding the environment variables the application normally reads.
 */
@TestConfiguration(proxyBeanMethods = false)
class PostgresContainerConfiguration {

    @Bean
    @ServiceConnection
    PostgreSQLContainer postgres() {
        // Keep in step with docker-compose.yml.
        return new PostgreSQLContainer("postgres:16-alpine");
    }
}
