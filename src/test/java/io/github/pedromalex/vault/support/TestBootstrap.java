package io.github.pedromalex.vault.support;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.HashMap;
import java.util.Map;

/**
 * Performs the one-time bootstrap at most once per running application and remembers its response. Every IT
 * that needs the first admin goes through here, so none depends on running before the others. Each Spring
 * context has its own server port and its own database, so the response is kept per port.
 */
public final class TestBootstrap {

    public static final String ADMIN_NAME = "first-admin";

    private static final Map<Integer, HttpResponse<String>> FIRST_BY_PORT = new HashMap<>();

    private TestBootstrap() {
    }

    public static synchronized HttpResponse<String> firstBootstrap(int port) throws Exception {
        HttpResponse<String> first = FIRST_BY_PORT.get(port);
        if (first == null) {
            first = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/v1/bootstrap"))
                            .header("Content-Type", "application/json")
                            .header("Authorization", "Bearer " + BootstrapTokenTestConfiguration.TOKEN)
                            .POST(HttpRequest.BodyPublishers.ofString("{\"name\": \"" + ADMIN_NAME + "\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
            FIRST_BY_PORT.put(port, first);
        }
        return first;
    }
}
