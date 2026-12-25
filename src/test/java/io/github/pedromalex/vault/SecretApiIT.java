package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.pedromalex.vault.support.IntegrationTest;
import io.github.pedromalex.vault.support.TestClients;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;

@IntegrationTest
class SecretApiIT {

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcClient jdbc;

    private String clientKey;

    @BeforeEach
    void issueAClientKey() throws Exception {
        clientKey = TestClients.register(port, "client", "it/*").apiKey();
    }

    @Test
    void storesAndReadsASecret() throws Exception {
        String path = uniquePath();

        HttpResponse<String> stored = put(path, "{\"value\": \"example-only-value\"}");
        HttpResponse<String> read = get(path);

        assertThat(stored.statusCode()).isEqualTo(201);
        assertThat(stored.body()).contains("\"version\":1").contains("\"path\":\"" + path + "\"");
        assertThat(read.statusCode()).isEqualTo(200);
        assertThat(read.body()).contains("\"value\":\"example-only-value\"").contains("\"version\":1");
    }

    /** T1: a dump of every table in the schema contains no value in clear. */
    @Test
    void theDatabaseNeverHoldsTheValueInClear() throws Exception {
        String marker = "plaintext-marker-" + UUID.randomUUID();
        put(uniquePath(), "{\"value\": \"" + marker + "\"}");
        byte[] needle = marker.getBytes(StandardCharsets.UTF_8);

        List<String> tables = jdbc.sql(
                "select table_name from information_schema.tables where table_schema = 'public'")
                .query(String.class).list();
        assertThat(tables).contains("secret", "secret_version");
        for (String table : tables) {
            for (Map<String, Object> row : jdbc.sql("select * from " + table).query().listOfRows()) {
                for (Object column : row.values()) {
                    assertThat(contains(column, needle)).as("table %s holds the value in clear", table).isFalse();
                }
            }
        }
    }

    /** T2: ciphertext and wrapped key copied from one secret to another do not decrypt there. */
    @Test
    void dataMovedFromAnotherSecretFailsToDecrypt() throws Exception {
        String source = uniquePath();
        String victim = uniquePath();
        put(source, "{\"value\": \"source-value\"}");
        put(victim, "{\"value\": \"victim-value\"}");

        int moved = jdbc.sql("""
                update secret_version v
                set ciphertext = s.ciphertext, wrapped_dek = s.wrapped_dek, kek_key_id = s.kek_key_id
                from secret_version s
                where v.secret_id = (select id from secret where path = :victim)
                  and s.secret_id = (select id from secret where path = :source)
                """).param("victim", victim).param("source", source).update();
        HttpResponse<String> read = get(victim);

        assertThat(moved).isEqualTo(1);
        assertThat(read.statusCode()).isEqualTo(500);
        assertThat(read.body()).doesNotContain("source-value").doesNotContain("victim-value");
    }

    @Test
    void onlyTheCiphertextMovedAlsoFails() throws Exception {
        String source = uniquePath();
        String victim = uniquePath();
        put(source, "{\"value\": \"source-value\"}");
        put(victim, "{\"value\": \"victim-value\"}");

        jdbc.sql("""
                update secret_version v set ciphertext = s.ciphertext
                from secret_version s
                where v.secret_id = (select id from secret where path = :victim)
                  and s.secret_id = (select id from secret where path = :source)
                """).param("victim", victim).param("source", source).update();

        assertThat(get(victim).statusCode()).isEqualTo(500);
    }

    @Test
    void aPathWithForbiddenCharactersIsABadRequest() throws Exception {
        HttpResponse<String> response = put("payments/bad%20key", "{\"value\": \"v\"}");

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.body()).contains("invalid_path");
    }

    @Test
    void anEmptyValueIsABadRequest() throws Exception {
        assertThat(put(uniquePath(), "{\"value\": \"\"}").statusCode()).isEqualTo(400);
        assertThat(put(uniquePath(), "not json").statusCode()).isEqualTo(400);
    }

    @Test
    void aValueOver64KibIsABadRequest() throws Exception {
        String big = "a".repeat(64 * 1024 + 1);

        HttpResponse<String> response = put(uniquePath(), "{\"value\": \"" + big + "\"}");

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.body()).contains("64 KiB");
    }

    @Test
    void aBodyFarOverTheLimitIsRefusedBeforeBeingRead() throws Exception {
        String huge = "a".repeat(512 * 1024);

        HttpResponse<String> response = put(uniquePath(), "{\"value\": \"" + huge + "\"}");

        assertThat(response.statusCode()).isEqualTo(413);
    }

    @Test
    void aMissingSecretIsNotFound() throws Exception {
        HttpResponse<String> response = get(uniquePath());

        assertThat(response.statusCode()).isEqualTo(404);
        assertThat(response.body()).contains("not_found");
    }

    @Test
    void storingAnExistingPathCreatesTheNextVersion() throws Exception {
        String path = uniquePath();
        put(path, "{\"value\": \"first\"}");

        HttpResponse<String> second = put(path, "{\"value\": \"second\"}");

        assertThat(second.statusCode()).isEqualTo(201);
        assertThat(second.body()).contains("\"version\":2");
        assertThat(get(path).body()).contains("\"value\":\"second\"").contains("\"version\":2");
        assertThat(get(path + "?version=1").body()).contains("\"value\":\"first\"").contains("\"version\":1");
    }

    @Test
    void everyVersionHasItsOwnWrappedDataKey() throws Exception {
        String path = uniquePath();
        put(path, "{\"value\": \"same-value\"}");
        put(path, "{\"value\": \"same-value\"}");

        List<byte[]> keys = jdbc.sql("""
                select v.wrapped_dek from secret_version v join secret s on s.id = v.secret_id
                where s.path = :path order by v.version
                """).param("path", path).query(byte[].class).list();

        assertThat(keys).hasSize(2);
        assertThat(keys.get(0)).isNotEqualTo(keys.get(1));
    }

    @Test
    void onlyTheFiveLatestVersionsAreKeptWithTheirKeys() throws Exception {
        String path = uniquePath();
        for (int i = 1; i <= 6; i++) {
            put(path, "{\"value\": \"v" + i + "\"}");
        }

        List<Integer> stored = jdbc.sql("""
                select v.version from secret_version v join secret s on s.id = v.secret_id
                where s.path = :path order by v.version
                """).param("path", path).query(Integer.class).list();

        assertThat(stored).containsExactly(2, 3, 4, 5, 6);
        assertThat(get(path + "?version=1").statusCode()).isEqualTo(404);
        assertThat(get(path + "?version=2").body()).contains("\"value\":\"v2\"");
    }

    @Test
    void concurrentUpdatesNeverShareAVersionNumber() throws Exception {
        String path = uniquePath();
        put(path, "{\"value\": \"v1\"}");

        List<Integer> statuses;
        try (ExecutorService pool = Executors.newFixedThreadPool(8)) {
            List<Future<HttpResponse<String>>> writes = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                String body = "{\"value\": \"concurrent-" + i + "\"}";
                writes.add(pool.submit(() -> put(path, body)));
            }
            statuses = new ArrayList<>();
            for (Future<HttpResponse<String>> write : writes) {
                statuses.add(write.get().statusCode());
            }
        }
        List<Integer> versions = jdbc.sql("""
                select v.version from secret_version v join secret s on s.id = v.secret_id
                where s.path = :path order by v.version
                """).param("path", path).query(Integer.class).list();

        // Each write either got its own version or was told to retry; none is lost silently.
        assertThat(statuses).allMatch(status -> status == 201 || status == 409).contains(201);
        long created = statuses.stream().filter(status -> status == 201).count();
        assertThat(versions).doesNotHaveDuplicates().hasSize((int) Math.min(5, created + 1));
        assertThat(versions.get(versions.size() - 1)).isEqualTo((int) created + 1);
    }

    @Test
    void aVersionThatNeverExistedIsNotFound() throws Exception {
        String path = uniquePath();
        put(path, "{\"value\": \"v1\"}");

        assertThat(get(path + "?version=99").statusCode()).isEqualTo(404);
    }

    @Test
    void anInvalidVersionIsABadRequest() throws Exception {
        String path = uniquePath();
        put(path, "{\"value\": \"v1\"}");

        assertThat(get(path + "?version=0").statusCode()).isEqualTo(400);
        assertThat(get(path + "?version=abc").statusCode()).isEqualTo(400);
        assertThat(get(path + "?version=").statusCode()).isEqualTo(400);
    }

    @Test
    void unknownRoutesAndMethodsKeepTheirHttpStatus() throws Exception {
        HttpResponse<String> unknownRoute = http.send(
                authorized(uri("/v1/nothing-here")).GET().build(), HttpResponse.BodyHandlers.ofString());
        HttpResponse<String> wrongMethod = http.send(
                authorized(uri("/v1/secrets/" + uniquePath())).POST(HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofString());

        assertThat(unknownRoute.statusCode()).isEqualTo(404);
        assertThat(wrongMethod.statusCode()).isEqualTo(405);
    }

    @Test
    void listsPathsAndVersionsUnderAPrefixWithoutValues() throws Exception {
        String root = "it/lst-" + UUID.randomUUID();
        put(root + "/payments/stripe-key", "{\"value\": \"value-one\"}");
        put(root + "/payments/stripe-key", "{\"value\": \"value-two\"}");
        put(root + "/payments-old/root", "{\"value\": \"value-three\"}");

        HttpResponse<String> listed = send("GET", "/v1/secrets?prefix=" + root + "/payments");

        assertThat(listed.statusCode()).isEqualTo(200);
        assertThat(listed.body())
                .isEqualTo("{\"secrets\":[{\"path\":\"" + root + "/payments/stripe-key\",\"versions\":[1,2]}]}")
                .doesNotContain("value-one", "value-two", "value-three");
    }

    @Test
    void anUnderscoreInThePrefixIsNotAWildcard() throws Exception {
        String root = "it/lst-" + UUID.randomUUID();
        put(root + "/team_1/key", "{\"value\": \"v\"}");
        put(root + "/teamX1/key", "{\"value\": \"v\"}");

        String body = send("GET", "/v1/secrets?prefix=" + root + "/team_1").body();

        assertThat(body).contains(root + "/team_1/key").doesNotContain("teamX1");
    }

    @Test
    void listingWithoutAPrefixIncludesEverySecretWithinThePolicies() throws Exception {
        String path = uniquePath();
        put(path, "{\"value\": \"v\"}");

        assertThat(send("GET", "/v1/secrets").body()).contains("\"path\":\"" + path + "\"");
    }

    @Test
    void anInvalidPrefixIsABadRequest() throws Exception {
        assertThat(send("GET", "/v1/secrets?prefix=payments/..").statusCode()).isEqualTo(400);
        assertThat(send("GET", "/v1/secrets?prefix=").statusCode()).isEqualTo(400);
    }

    @Test
    void deletingRemovesTheSecretAndEveryVersion() throws Exception {
        String path = uniquePath();
        put(path, "{\"value\": \"v1\"}");
        put(path, "{\"value\": \"v2\"}");

        HttpResponse<String> deleted = send("DELETE", "/v1/secrets/" + path);

        assertThat(deleted.statusCode()).isEqualTo(204);
        assertThat(get(path).statusCode()).isEqualTo(404);
        assertThat(get(path + "?version=1").statusCode()).isEqualTo(404);
        assertThat(jdbc.sql("""
                select count(*) from secret_version v
                where not exists (select 1 from secret s where s.id = v.secret_id)
                """).query(Integer.class).single()).isZero();
        assertThat(jdbc.sql("select count(*) from secret where path = :path").param("path", path)
                .query(Integer.class).single()).isZero();
    }

    @Test
    void deletingAMissingSecretIsNotFound() throws Exception {
        assertThat(send("DELETE", "/v1/secrets/" + uniquePath()).statusCode()).isEqualTo(404);
    }

    private HttpResponse<String> send(String method, String pathAndQuery) throws Exception {
        return http.send(authorized(uri(pathAndQuery)).method(method, HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> put(String path, String json) throws Exception {
        return http.send(authorized(uri("/v1/secrets/" + path))
                        .header("Content-Type", "application/json")
                        .PUT(HttpRequest.BodyPublishers.ofString(json))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> get(String path) throws Exception {
        return http.send(authorized(uri("/v1/secrets/" + path)).GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private HttpRequest.Builder authorized(URI uri) {
        return HttpRequest.newBuilder(uri).header("Authorization", "Bearer " + clientKey);
    }

    private URI uri(String path) {
        return URI.create("http://localhost:" + port + path);
    }

    private static String uniquePath() {
        return "it/" + UUID.randomUUID();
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
