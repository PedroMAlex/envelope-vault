package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.pedromalex.vault.support.IntegrationTest;
import io.github.pedromalex.vault.support.TestClients;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.web.server.LocalServerPort;

/** T4 and T9 through the API: path policies granted by the admin, and one 404 for forbidden and missing. */
@IntegrationTest
class PathPolicyApiIT {

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;

    /** Unique per test, so policies granted here match only the secrets this test created. */
    private String root;
    private String adminKey;
    /** Owns everything under the root, to create secrets the other clients try to reach. */
    private String ownerKey;

    @BeforeEach
    void aRootWithItsOwner() throws Exception {
        root = "pol-" + UUID.randomUUID();
        adminKey = TestClients.adminKey(port);
        ownerKey = TestClients.register(port, "client", root + "/*").apiKey();
    }

    @Test
    void aClientWithoutPoliciesAccessesNothing() throws Exception {
        String existing = root + "/payments/stripe-key";
        assertThat(put(existing, ownerKey).statusCode()).isEqualTo(201);
        String none = TestClients.register(port, "client").apiKey();

        assertThat(send("GET", "/v1/secrets/" + existing, none).statusCode()).isEqualTo(404);
        assertThat(put(root + "/payments/planted", none).statusCode()).isEqualTo(404);
        assertThat(send("DELETE", "/v1/secrets/" + existing, none).statusCode()).isEqualTo(404);
        assertThat(send("GET", "/v1/secrets", none).body()).isEqualTo("{\"secrets\":[]}");
        assertThat(send("GET", "/v1/secrets/" + existing, ownerKey).statusCode()).isEqualTo(200);
        assertThat(send("GET", "/v1/secrets/" + root + "/payments/planted", ownerKey).statusCode()).isEqualTo(404);
    }

    @Test
    void aPolicyCoversItsPrefixAtAnyDepthButNotASiblingThatSharesTheText() throws Exception {
        put(root + "/payments/x", ownerKey);
        put(root + "/payments/a/b", ownerKey);
        put(root + "/payments-old/x", ownerKey);
        String payments = TestClients.register(port, "client", root + "/payments/*").apiKey();

        assertThat(send("GET", "/v1/secrets/" + root + "/payments/x", payments).statusCode()).isEqualTo(200);
        assertThat(send("GET", "/v1/secrets/" + root + "/payments/a/b", payments).statusCode()).isEqualTo(200);
        assertThat(send("GET", "/v1/secrets/" + root + "/payments-old/x", payments).statusCode()).isEqualTo(404);
    }

    @Test
    void theListingShowsOnlyPathsWithinThePolicies() throws Exception {
        put(root + "/payments/x", ownerKey);
        put(root + "/payments/a/b", ownerKey);
        put(root + "/payments-old/x", ownerKey);
        put(root + "/hr/salaries", ownerKey);
        String payments = TestClients.register(port, "client", root + "/payments/*").apiKey();

        String expected = "{\"secrets\":[{\"path\":\"" + root + "/payments/a/b\",\"versions\":[1]},"
                + "{\"path\":\"" + root + "/payments/x\",\"versions\":[1]}]}";
        assertThat(send("GET", "/v1/secrets", payments).body()).isEqualTo(expected);
        assertThat(send("GET", "/v1/secrets?prefix=" + root, payments).body()).isEqualTo(expected);
        assertThat(send("GET", "/v1/secrets?prefix=" + root + "/hr", payments).body()).isEqualTo("{\"secrets\":[]}");
    }

    /** T9: byte for byte, nothing tells a forbidden secret that exists from one that does not. */
    @Test
    void aForbiddenSecretThatExistsAnswersExactlyLikeOneThatDoesNot() throws Exception {
        String existing = root + "/hr/salaries";
        String missing = root + "/hr/nothing-here";
        put(existing, ownerKey);
        String payments = TestClients.register(port, "client", root + "/payments/*").apiKey();

        List<List<HttpResponse<String>>> pairs = List.of(
                List.of(send("GET", "/v1/secrets/" + existing, payments),
                        send("GET", "/v1/secrets/" + missing, payments)),
                List.of(send("GET", "/v1/secrets/" + existing + "?version=1", payments),
                        send("GET", "/v1/secrets/" + missing + "?version=1", payments)),
                List.of(send("DELETE", "/v1/secrets/" + existing, payments),
                        send("DELETE", "/v1/secrets/" + missing, payments)),
                // A permitted path that holds no secret answers the same way too.
                List.of(send("GET", "/v1/secrets/" + existing, payments),
                        send("GET", "/v1/secrets/" + root + "/payments/nothing-here", payments)));

        for (List<HttpResponse<String>> pair : pairs) {
            HttpResponse<String> forbidden = pair.get(0);
            HttpResponse<String> notFound = pair.get(1);
            assertThat(forbidden.statusCode()).isEqualTo(404);
            assertThat(forbidden.statusCode()).isEqualTo(notFound.statusCode());
            assertThat(forbidden.body().getBytes()).isEqualTo(notFound.body().getBytes());
            assertThat(headersWithoutDate(forbidden)).isEqualTo(headersWithoutDate(notFound));
        }
        assertThat(send("GET", "/v1/secrets/" + existing, ownerKey).statusCode()).isEqualTo(200);
    }

    @Test
    void aForbiddenWriteAnswersLikeANotFoundAndStoresNothing() throws Exception {
        String payments = TestClients.register(port, "client", root + "/payments/*").apiKey();

        HttpResponse<String> forbidden = put(root + "/hr/planted", payments);
        HttpResponse<String> notFound = send("GET", "/v1/secrets/" + root + "/hr/planted", payments);

        assertThat(forbidden.statusCode()).isEqualTo(404);
        assertThat(forbidden.body()).isEqualTo(notFound.body());
        assertThat(send("GET", "/v1/secrets/" + root + "/hr/planted", ownerKey).statusCode()).isEqualTo(404);
    }

    @Test
    void theAdminGrantsAndRemovesPoliciesEffectiveOnTheNextRequest() throws Exception {
        put(root + "/payments/x", ownerKey);
        TestClients.Issued client = TestClients.register(port, "client");
        String policyRoute = "/v1/admin/clients/" + client.id() + "/policies/" + root + "/payments/*";

        assertThat(send("GET", "/v1/secrets/" + root + "/payments/x", client.apiKey()).statusCode()).isEqualTo(404);
        assertThat(send("PUT", policyRoute, adminKey).statusCode()).isEqualTo(204);
        assertThat(send("PUT", policyRoute, adminKey).statusCode()).as("granting twice").isEqualTo(204);
        assertThat(send("GET", "/v1/secrets/" + root + "/payments/x", client.apiKey()).statusCode()).isEqualTo(200);

        assertThat(send("DELETE", policyRoute, adminKey).statusCode()).isEqualTo(204);
        assertThat(send("GET", "/v1/secrets/" + root + "/payments/x", client.apiKey()).statusCode()).isEqualTo(404);
        assertThat(send("DELETE", policyRoute, adminKey).statusCode()).as("removing again").isEqualTo(404);
    }

    @Test
    void anInvalidPolicyOrAnUnknownClientIsRefused() throws Exception {
        TestClients.Issued client = TestClients.register(port, "client");
        String route = "/v1/admin/clients/" + client.id() + "/policies/";

        for (String invalid : List.of(root, root + "/", "*", root + "/*/x", root + "/../*")) {
            assertThat(send("PUT", route + invalid, adminKey).statusCode()).as(invalid).isEqualTo(400);
        }
        assertThat(send("PUT", "/v1/admin/clients/" + UUID.randomUUID() + "/policies/" + root + "/*", adminKey)
                .statusCode()).isEqualTo(404);
    }

    @Test
    void onlyAnAdminManagesPolicies() throws Exception {
        TestClients.Issued client = TestClients.register(port, "client");
        String route = "/v1/admin/clients/" + client.id() + "/policies/" + root + "/*";

        assertThat(send("PUT", route, client.apiKey()).statusCode()).isEqualTo(403);
        assertThat(send("PUT", route, ownerKey).statusCode()).isEqualTo(403);
        assertThat(send("GET", "/v1/secrets/" + root + "/x", client.apiKey()).statusCode()).isEqualTo(404);
    }

    private static Map<String, List<String>> headersWithoutDate(HttpResponse<String> response) {
        Map<String, List<String>> headers = new TreeMap<>(response.headers().map());
        headers.remove("date");
        return headers;
    }

    private HttpResponse<String> put(String path, String key) throws Exception {
        return http.send(HttpRequest.newBuilder(uri("/v1/secrets/" + path))
                        .header("Authorization", "Bearer " + key)
                        .header("Content-Type", "application/json")
                        .PUT(HttpRequest.BodyPublishers.ofString("{\"value\": \"v\"}"))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> send(String method, String pathAndQuery, String key) throws Exception {
        return http.send(HttpRequest.newBuilder(uri(pathAndQuery))
                        .header("Authorization", "Bearer " + key)
                        .method(method, HttpRequest.BodyPublishers.noBody())
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private URI uri(String path) {
        return URI.create("http://localhost:" + port + path);
    }
}
