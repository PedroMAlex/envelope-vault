package io.github.pedromalex.vault.support;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.context.annotation.Import;

/**
 * Marks a test that runs the whole application on a random port against a real PostgreSQL in a
 * container, with the schema built by the Flyway migrations and a master keyset generated for the run.
 * This is the API seam of the PRD.
 *
 * <p>Every class with this annotation shares one Spring context, so the container starts once per
 * test run. The rate limits of that context are far above what the tests send, because all of them share
 * one address and one admin key; {@code RateLimitIT} sets small limits, and so gets a context of its own.
 * Name such classes {@code *IT} so that Failsafe, not Surefire, runs them. The one exception is a benchmark that must stay out of CI: it takes a name neither plugin matches and runs only on request.
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT, properties = {
        "vault.rate-limit.ip.max-failures=100000",
        "vault.rate-limit.client.max-requests=100000"})
@Import({PostgresContainerConfiguration.class, MasterKeysetTestConfiguration.class, AuditKeysetTestConfiguration.class,
        BootstrapTokenTestConfiguration.class})
public @interface IntegrationTest {
}
