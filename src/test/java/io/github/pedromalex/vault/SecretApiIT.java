package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.pedromalex.vault.support.IntegrationTest;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.UUID;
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

    @Test
    void storesAndReadsASecret() throws Exception {
        String path = uniquePath();

        HttpResponse<String> stored = put(path, "{\"value\": \"example-only-value\"}");
        HttpResponse<String> read = get(path);

        assertThat(stored.statusCode()).isEqualTo(201);
        assertThat(stored.body()).contains("\"version\":1").contains("\"path\":\"" + path + "\"");
        assertThat(read.statusCode()).isEqualTo(200);
        assertThat(read.body()).contains("\"value\":\"example-only-value\"");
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
    void storingTheSamePathTwiceIsAConflict() throws Exception {
        String path = uniquePath();
        put(path, "{\"value\": \"first\"}");

        assertThat(put(path, "{\"value\": \"second\"}").statusCode()).isEqualTo(409);
        assertThat(get(path).body()).contains("\"value\":\"first\"");
    }

    @Test
    void unknownRoutesAndMethodsKeepTheirHttpStatus() throws Exception {
        HttpResponse<String> unknownRoute = http.send(
                HttpRequest.newBuilder(uri("/v1/nothing-here")).GET().build(), HttpResponse.BodyHandlers.ofString());
        HttpResponse<String> wrongMethod = http.send(
                HttpRequest.newBuilder(uri("/v1/secrets/" + uniquePath())).POST(HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofString());

        assertThat(unknownRoute.statusCode()).isEqualTo(404);
        assertThat(wrongMethod.statusCode()).isEqualTo(405);
    }

    private HttpResponse<String> put(String path, String json) throws Exception {
        return http.send(HttpRequest.newBuilder(uri("/v1/secrets/" + path))
                        .header("Content-Type", "application/json")
                        .PUT(HttpRequest.BodyPublishers.ofString(json))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> get(String path) throws Exception {
        return http.send(HttpRequest.newBuilder(uri("/v1/secrets/" + path)).GET().build(),
                HttpResponse.BodyHandlers.ofString());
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
