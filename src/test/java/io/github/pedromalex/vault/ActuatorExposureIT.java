package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.pedromalex.vault.support.IntegrationTest;
import io.github.pedromalex.vault.support.TestClients;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * T7: from the Actuator, only health answers over HTTP. The other paths are asked with a valid admin key,
 * so a 404 proves the endpoint is gone, not just that the key was missing (ApiKeyAuthenticationIT covers that).
 */
@IntegrationTest
class ActuatorExposureIT {

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;

    /** heapdump would hand out the process memory, with keys in it; env and configprops the configuration. */
    @ParameterizedTest
    @ValueSource(strings = {"heapdump", "env", "configprops", "threaddump", "beans", "mappings", "loggers",
            "metrics", "info", "conditions", "scheduledtasks", "sbom", "shutdown"})
    void everyEndpointButHealthIsNotFound(String endpoint) throws Exception {
        assertThat(get("/actuator/" + endpoint, TestClients.adminKey(port)).statusCode()).isEqualTo(404);
    }

    @Test
    void theActuatorIndexLinksOnlyToHealth() throws Exception {
        HttpResponse<String> index = get("/actuator", TestClients.adminKey(port));

        assertThat(index.statusCode()).isEqualTo(200);
        assertThat(index.body()).contains("/actuator/health")
                .doesNotContain("heapdump", "\"env\"", "configprops", "loggers", "metrics", "beans");
    }

    @Test
    void healthShowsTheStatusWithoutDetails() throws Exception {
        HttpResponse<String> health = get("/actuator/health", null);

        assertThat(health.statusCode()).isEqualTo(200);
        assertThat(health.body()).contains("\"status\":\"UP\"").doesNotContain("components", "details");
    }

    private HttpResponse<String> get(String path, String apiKey) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).GET();
        if (apiKey != null) {
            request.header("Authorization", "Bearer " + apiKey);
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }
}
