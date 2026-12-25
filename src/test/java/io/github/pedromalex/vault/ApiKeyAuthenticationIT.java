package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.pedromalex.vault.support.IntegrationTest;
import io.github.pedromalex.vault.support.TestClients;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.web.server.LocalServerPort;

/** T4: every route but health and the bootstrap needs an API key, and the key's scope decides the routes. */
@IntegrationTest
class ApiKeyAuthenticationIT {

    private static final String UNAUTHORIZED_BODY =
            "{\"error\":\"unauthorized\",\"message\":\"a valid API key is required\"}";

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;

    @Test
    void withoutAKeyOrWithAnInvalidOrRevokedOneEveryRouteAnswersTheSame401() throws Exception {
        TestClients.Issued revoked = TestClients.register(port, "client", "auth/*");
        assertThat(send("DELETE", "/v1/admin/clients/" + revoked.id() + "/key", TestClients.adminKey(port)).statusCode())
                .isEqualTo(204);
        List<String> keys = Arrays.asList(
                null, "", "not-a-key", "evk_" + "A".repeat(43), revoked.apiKey());
        List<String> routes = List.of("/v1/secrets", "/v1/secrets/" + uniquePath(), "/v1/admin/clients",
                "/v1/nothing-here", "/actuator", "/actuator/env");

        for (String key : keys) {
            for (String route : routes) {
                HttpResponse<String> response = send("GET", route, key);
                assertThat(response.statusCode()).as("GET %s", route).isEqualTo(401);
                assertThat(response.body()).as("GET %s", route).isEqualTo(UNAUTHORIZED_BODY);
                assertThat(response.headers().firstValue("WWW-Authenticate")).hasValue("Bearer");
            }
        }
    }

    @Test
    void aKeyWithoutTheBearerSchemeIsNotAccepted() throws Exception {
        String key = TestClients.register(port, "client", "auth/*").apiKey();

        HttpResponse<String> response = http.send(HttpRequest.newBuilder(uri("/v1/secrets"))
                .header("Authorization", key).GET().build(), HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void anAdminKeyNeitherReadsNorWritesSecretValues() throws Exception {
        String admin = TestClients.adminKey(port);
        String client = TestClients.register(port, "client", "auth/*").apiKey();
        String existing = uniquePath();
        String untouched = uniquePath();
        assertThat(put(existing, "{\"value\": \"admin-must-not-see\"}", client).statusCode()).isEqualTo(201);

        List<HttpResponse<String>> attempts = List.of(
                send("GET", "/v1/secrets/" + existing, admin),
                send("GET", "/v1/secrets/" + existing + "?version=1", admin),
                send("GET", "/v1/secrets", admin),
                put(existing, "{\"value\": \"overwritten\"}", admin),
                put(untouched, "{\"value\": \"planted\"}", admin),
                send("DELETE", "/v1/secrets/" + existing, admin));

        assertThat(attempts).allSatisfy(response -> {
            assertThat(response.statusCode()).as("%s %s", response.request().method(), response.request().uri())
                    .isEqualTo(403);
            assertThat(response.body()).doesNotContain("admin-must-not-see");
        });
        assertThat(send("GET", "/v1/secrets/" + existing, client).body())
                .contains("\"value\":\"admin-must-not-see\"").contains("\"version\":1");
        assertThat(send("GET", "/v1/secrets/" + untouched, client).statusCode()).isEqualTo(404);
    }

    @Test
    void aClientKeyCannotUseTheAdminRoutes() throws Exception {
        TestClients.Issued client = TestClients.register(port, "client", "auth/*");
        TestClients.Issued other = TestClients.register(port, "client", "auth/*");

        HttpResponse<String> register = send("POST", "/v1/admin/clients", client.apiKey(),
                "{\"name\": \"by-a-client\", \"scope\": \"admin\"}");
        HttpResponse<String> revoke = send("DELETE", "/v1/admin/clients/" + other.id() + "/key", client.apiKey());
        // A percent-encoded route is still the admin route.
        HttpResponse<String> encoded = send("POST", "/v1/%61dmin/clients", client.apiKey(),
                "{\"name\": \"by-a-client\", \"scope\": \"admin\"}");

        assertThat(List.of(register, revoke, encoded)).allSatisfy(response ->
                assertThat(response.statusCode()).isEqualTo(403));
        assertThat(send("GET", "/v1/secrets", other.apiKey()).statusCode()).isEqualTo(200);
    }

    @Test
    void aClientKeyUsesTheSecretRoutesAndAnAdminKeyTheAdminRoutes() throws Exception {
        String client = TestClients.register(port, "client", "auth/*").apiKey();
        String path = uniquePath();

        assertThat(put(path, "{\"value\": \"v\"}", client).statusCode()).isEqualTo(201);
        assertThat(send("GET", "/v1/secrets/" + path, client).statusCode()).isEqualTo(200);
        assertThat(send("DELETE", "/v1/secrets/" + path, client).statusCode()).isEqualTo(204);
        assertThat(TestClients.register(port, "admin").apiKey()).startsWith("evk_");
    }

    @Test
    void aRevocationTakesEffectOnTheNextRequest() throws Exception {
        String admin = TestClients.adminKey(port);
        TestClients.Issued client = TestClients.register(port, "client", "auth/*");
        String path = uniquePath();
        assertThat(put(path, "{\"value\": \"v\"}", client.apiKey()).statusCode()).isEqualTo(201);

        HttpResponse<String> revoked = send("DELETE", "/v1/admin/clients/" + client.id() + "/key", admin);
        HttpResponse<String> next = send("GET", "/v1/secrets/" + path, client.apiKey());

        assertThat(revoked.statusCode()).isEqualTo(204);
        assertThat(next.statusCode()).isEqualTo(401);
        assertThat(send("DELETE", "/v1/admin/clients/" + client.id() + "/key", admin).statusCode()).isEqualTo(204);
    }

    @Test
    void revokingAnUnknownOrMalformedClientIdFails() throws Exception {
        String admin = TestClients.adminKey(port);

        HttpResponse<String> unknown = send("DELETE", "/v1/admin/clients/" + UUID.randomUUID() + "/key", admin);
        HttpResponse<String> malformed = send("DELETE", "/v1/admin/clients/not-a-uuid/key", admin);

        assertThat(unknown.statusCode()).isEqualTo(404);
        assertThat(unknown.body()).contains("not_found");
        assertThat(malformed.statusCode()).isEqualTo(400);
    }

    @Test
    void onlyHealthAndTheBootstrapAnswerWithoutAKey() throws Exception {
        assertThat(send("GET", "/actuator/health", null).statusCode()).isEqualTo(200);
        // The bootstrap has its own one-time token; without it the answer is its usual refusal, not a 401.
        assertThat(send("POST", "/v1/bootstrap", null, "{\"name\": \"x\"}").statusCode()).isEqualTo(403);
        assertThat(send("GET", "/actuator/health/db", null).statusCode()).isEqualTo(401);
    }

    /**
     * The container normalises the path before the filter sees it, while Spring MVC routes on the raw one.
     * Here the filter sees "/v1/bootstrap" and lets the request through without a key; the secret route
     * must still refuse it for lack of a key, before the path is even validated.
     */
    @Test
    void aDotDotPathThatLooksLikeTheBootstrapStillNeedsAKey() throws Exception {
        HttpResponse<String> response = send("GET", "/v1/secrets/../bootstrap", null);

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.body()).isEqualTo(UNAUTHORIZED_BODY);
    }

    private HttpResponse<String> put(String path, String json, String key) throws Exception {
        return send("PUT", "/v1/secrets/" + path, key, json);
    }

    private HttpResponse<String> send(String method, String path, String key) throws Exception {
        return send(method, path, key, null);
    }

    private HttpResponse<String> send(String method, String path, String key, String json) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(uri(path));
        if (key != null) {
            request.header("Authorization", "Bearer " + key);
        }
        if (json == null) {
            request.method(method, HttpRequest.BodyPublishers.noBody());
        } else {
            request.header("Content-Type", "application/json").method(method, HttpRequest.BodyPublishers.ofString(json));
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private URI uri(String path) {
        return URI.create("http://localhost:" + port + path);
    }

    private static String uniquePath() {
        return "auth/" + UUID.randomUUID();
    }
}
