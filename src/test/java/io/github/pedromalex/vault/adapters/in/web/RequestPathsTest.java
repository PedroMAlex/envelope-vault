package io.github.pedromalex.vault.adapters.in.web;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Console paths pass without an API key, so the line between them and the API decides who must authenticate. */
class RequestPathsTest {

    @ParameterizedTest
    @ValueSource(strings = {"/v1", "/v1/", "/v1/admin/clients", "/actuator", "/actuator/health", "/error", "/error/x"})
    void theApiIsEverythingUnderItsPrefixes(String path) {
        assertThat(RequestPaths.isApi(path)).isTrue();
    }

    /** Failure case: a path that only starts with the same letters is not the API, and gets no access to it either. */
    @ParameterizedTest
    @ValueSource(strings = {"/", "/index.html", "/assets/index.js", "/clients/some-client", "/v1x", "/v10/secrets",
            "/actuatorx", "/errors"})
    void anythingElseBelongsToTheConsole(String path) {
        assertThat(RequestPaths.isApi(path)).isFalse();
    }
}
