package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.pedromalex.vault.support.IntegrationTest;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.web.server.LocalServerPort;

/** T7: from the Actuator, only health answers over HTTP. */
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
        assertThat(get("/actuator/" + endpoint).statusCode()).isEqualTo(404);
    }

    @Test
    void theActuatorIndexLinksOnlyToHealth() throws Exception {
        HttpResponse<String> index = get("/actuator");

        assertThat(index.statusCode()).isEqualTo(200);
        assertThat(index.body()).contains("/actuator/health")
                .doesNotContain("heapdump", "\"env\"", "configprops", "loggers", "metrics", "beans");
    }

    @Test
    void healthShowsTheStatusWithoutDetails() throws Exception {
        HttpResponse<String> health = get("/actuator/health");

        assertThat(health.statusCode()).isEqualTo(200);
        assertThat(health.body()).contains("\"status\":\"UP\"").doesNotContain("components", "details");
    }

    private HttpResponse<String> get(String path) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }
}
