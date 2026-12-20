package io.github.pedromalex.vault.support;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

/**
 * Performs the one-time bootstrap at most once per test run and remembers its response. Every IT that
 * needs the first admin goes through here, so none depends on running before the others.
 */
public final class TestBootstrap {

    public static final String ADMIN_NAME = "first-admin";

    private static HttpResponse<String> first;

    private TestBootstrap() {
    }

    public static synchronized HttpResponse<String> firstBootstrap(int port) throws Exception {
        if (first == null) {
            first = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/v1/bootstrap"))
                            .header("Content-Type", "application/json")
                            .header("Authorization", "Bearer " + BootstrapTokenTestConfiguration.TOKEN)
                            .POST(HttpRequest.BodyPublishers.ofString("{\"name\": \"" + ADMIN_NAME + "\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
        }
        return first;
    }
}
