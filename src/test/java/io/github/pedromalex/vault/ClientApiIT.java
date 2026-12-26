package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.pedromalex.vault.support.BootstrapTokenTestConfiguration;
import io.github.pedromalex.vault.support.IntegrationTest;
import io.github.pedromalex.vault.support.TestBootstrap;
import io.github.pedromalex.vault.support.TestClients;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.json.JsonParserFactory;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;

@IntegrationTest
class ClientApiIT {

    private static final Pattern API_KEY = Pattern.compile("\"apiKey\":\"(evk_[A-Za-z0-9_-]{43})\"");

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcClient jdbc;

    /** The bootstrap state is shared by every IT in the run, so the first one goes through TestBootstrap. */
    @Test
    void theBootstrapCreatesOneAdminAndThenRefusesTheSameWayAsAWrongToken() throws Exception {
        HttpResponse<String> first = TestBootstrap.firstBootstrap(port);
        HttpResponse<String> again = bootstrap("Bearer " + BootstrapTokenTestConfiguration.TOKEN, "second-admin");
        HttpResponse<String> wrongToken = bootstrap("Bearer " + BootstrapTokenTestConfiguration.TOKEN + "x", "x");
        HttpResponse<String> noToken = bootstrap(null, "x");

        assertThat(first.statusCode()).isEqualTo(201);
        assertThat(first.body()).contains("\"scope\":\"admin\"").containsPattern(API_KEY);
        assertThat(List.of(again, wrongToken, noToken)).allSatisfy(response -> {
            assertThat(response.statusCode()).isEqualTo(403);
            assertThat(response.body()).isEqualTo(again.body());
        });
        assertThat(jdbc.sql("select count(*) from client where scope = 'admin' and name = 'second-admin'")
                .query(Integer.class).single()).isZero();
    }

    @Test
    void registersAClientAndReturnsItsKeyOnce() throws Exception {
        String name = uniqueName();

        HttpResponse<String> created = register(name, "client");

        assertThat(created.statusCode()).isEqualTo(201);
        assertThat(created.body()).contains("\"name\":\"" + name + "\"").contains("\"scope\":\"client\"");
        assertThat(keyIn(created)).startsWith("evk_");
    }

    /** T5: the key is stored only as its SHA-256, and never shows up again anywhere. */
    @Test
    void theKeyIsStoredOnlyAsItsHash() throws Exception {
        String name = uniqueName();
        String key = keyIn(register(name, "client"));
        byte[] keyBytes = key.getBytes(StandardCharsets.UTF_8);

        byte[] stored = jdbc.sql("select key_hash from client where name = :name").param("name", name)
                .query(byte[].class).single();
        assertThat(stored).isEqualTo(MessageDigest.getInstance("SHA-256").digest(keyBytes));

        List<String> tables = jdbc.sql(
                "select table_name from information_schema.tables where table_schema = 'public'")
                .query(String.class).list();
        for (String table : tables) {
            for (Map<String, Object> row : jdbc.sql("select * from " + table).query().listOfRows()) {
                for (Object column : row.values()) {
                    assertThat(contains(column, keyBytes)).as("table %s holds the API key", table).isFalse();
                }
            }
        }
        assertThat(register(uniqueName(), "client").body()).doesNotContain(key);
        assertThat(send("GET", "/v1/secrets", null, key).body()).doesNotContain(key);
    }

    @Test
    void aNameAlreadyInUseIsAConflict() throws Exception {
        String name = uniqueName();
        register(name, "client");

        HttpResponse<String> again = register(name, "admin");

        assertThat(again.statusCode()).isEqualTo(409);
        assertThat(again.body()).contains("name_taken");
    }

    @Test
    void anInvalidNameOrScopeIsABadRequest() throws Exception {
        assertThat(register("has spaces", "client").statusCode()).isEqualTo(400);
        assertThat(register(uniqueName(), "superuser").statusCode()).isEqualTo(400);
        assertThat(register(uniqueName(), null).statusCode()).isEqualTo(400);
    }

    @Test
    void anAdminListsEveryClientWithItsPoliciesAndKeyState() throws Exception {
        String reportsName = uniqueName();
        String legacyName = uniqueName();
        String adminName = uniqueName();
        register(adminName, "admin");
        String reportsId = idIn(register(reportsName, "client"));
        String legacyId = idIn(register(legacyName, "client"));
        assertThat(send("PUT", "/v1/admin/clients/" + reportsId + "/policies/reports/*", null,
                TestClients.adminKey(port)).statusCode()).isEqualTo(204);
        assertThat(send("DELETE", "/v1/admin/clients/" + legacyId + "/key", null, TestClients.adminKey(port))
                .statusCode()).isEqualTo(204);

        HttpResponse<String> listed = send("GET", "/v1/admin/clients", null, TestClients.adminKey(port));

        assertThat(listed.statusCode()).isEqualTo(200);
        List<Map<String, Object>> clients = clientsIn(listed);
        assertThat(clients).extracting(client -> (String) client.get("name")).isSorted();
        Map<String, Object> reports = byName(clients, reportsName);
        assertThat(reports).containsEntry("id", reportsId).containsEntry("scope", "client")
                .containsEntry("policies", List.of("reports/*")).containsEntry("keyState", "active")
                .containsEntry("revokedAt", null);
        assertThat(reports.get("createdAt")).isNotNull();
        Map<String, Object> legacy = byName(clients, legacyName);
        assertThat(legacy).containsEntry("policies", List.of()).containsEntry("keyState", "revoked");
        assertThat(legacy.get("revokedAt")).isNotNull();
        assertThat(byName(clients, adminName)).containsEntry("scope", "admin");
    }

    /** A read without effect, like the search of the trail itself: listing adds no audit entry. */
    @Test
    void listingAddsNothingToTheAuditTrail() throws Exception {
        String admin = TestClients.adminKey(port);
        long before = jdbc.sql("select count(*) from audit_entry").query(Long.class).single();

        assertThat(send("GET", "/v1/admin/clients", null, admin).statusCode()).isEqualTo(200);

        assertThat(jdbc.sql("select count(*) from audit_entry").query(Long.class).single()).isEqualTo(before);
    }

    /** T5: neither a key nor its stored hash leaves the vault through the listing, in any common encoding. */
    @Test
    void theListingCarriesNoKeyAndNoKeyHash() throws Exception {
        String key = keyIn(register(uniqueName(), "client"));

        HttpResponse<String> listed = send("GET", "/v1/admin/clients", null, TestClients.adminKey(port));
        assertThat(listed.statusCode()).isEqualTo(200);
        String body = listed.body();

        assertThat(body).doesNotContain(key).doesNotContain("evk_");
        // No field beyond the documented ones: a key or hash cannot slip in under a new name.
        assertThat(clientsIn(listed)).allSatisfy(client -> assertThat(client.keySet()).containsExactlyInAnyOrder(
                "id", "name", "scope", "policies", "keyState", "revokedAt", "createdAt"));
        for (byte[] hash : jdbc.sql("select key_hash from client").query(byte[].class).list()) {
            assertThat(body).doesNotContainIgnoringCase(HexFormat.of().formatHex(hash))
                    .doesNotContain(Base64.getEncoder().encodeToString(hash))
                    .doesNotContain(Base64.getUrlEncoder().withoutPadding().encodeToString(hash));
        }
    }

    @Test
    void onlyAdminsListClients() throws Exception {
        String clientKey = TestClients.register(port, "client", "only/*").apiKey();

        assertThat(send("GET", "/v1/admin/clients", null, clientKey).statusCode()).isEqualTo(403);
        HttpResponse<String> anonymous = http.send(HttpRequest.newBuilder(uri("/v1/admin/clients")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(anonymous.statusCode()).isEqualTo(401);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> clientsIn(HttpResponse<String> response) {
        return (List<Map<String, Object>>) JsonParserFactory.getJsonParser().parseMap(response.body()).get("clients");
    }

    private static Map<String, Object> byName(List<Map<String, Object>> clients, String name) {
        return clients.stream().filter(client -> name.equals(client.get("name"))).findFirst().orElseThrow();
    }

    private static String idIn(HttpResponse<String> response) {
        return (String) JsonParserFactory.getJsonParser().parseMap(response.body()).get("id");
    }

    private HttpResponse<String> bootstrap(String authorization, String name) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(uri("/v1/bootstrap"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"name\": \"" + name + "\"}"));
        if (authorization != null) {
            request.header("Authorization", authorization);
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> register(String name, String scope) throws Exception {
        String body = scope == null ? "{\"name\": \"" + name + "\"}"
                : "{\"name\": \"" + name + "\", \"scope\": \"" + scope + "\"}";
        return send("POST", "/v1/admin/clients", body, TestClients.adminKey(port));
    }

    private HttpResponse<String> send(String method, String path, String json, String apiKey) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(uri(path)).header("Authorization", "Bearer " + apiKey);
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

    private static String keyIn(HttpResponse<String> response) {
        Matcher matcher = API_KEY.matcher(response.body());
        assertThat(matcher.find()).as("response carries an API key: %s", response.body()).isTrue();
        return matcher.group(1);
    }

    private static String uniqueName() {
        return "client-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private static boolean contains(Object column, byte[] needle) {
        byte[] haystack = column instanceof byte[] bytes ? bytes
                : String.valueOf(column).getBytes(StandardCharsets.UTF_8);
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }
}
