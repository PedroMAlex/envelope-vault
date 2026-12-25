package io.github.pedromalex.vault.adapters.in.web;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/**
 * T7: request and response bodies that carry a secret value or an API key never print it, because
 * Spring writes them with {@code toString()} at TRACE level. SecretLeakIT proves the same end to end.
 */
class MaskedBodiesTest {

    private static final String SECRET = "do-not-print-me";

    @Test
    void aStoreRequestMasksTheValue() {
        assertThat(new SecretController.StoreRequest(SECRET).toString())
                .doesNotContain(SECRET).contains("***");
    }

    @Test
    void aSecretResponseMasksTheValueButKeepsPathAndVersion() {
        assertThat(new SecretController.SecretResponse("payments/stripe-key", 3, SECRET).toString())
                .doesNotContain(SECRET).contains("payments/stripe-key", "3", "***");
    }

    @Test
    void anIssuedResponseMasksTheApiKey() {
        assertThat(new ClientController.IssuedResponse("id-1", "billing", "client", SECRET).toString())
                .doesNotContain(SECRET).contains("billing", "***");
    }
}
