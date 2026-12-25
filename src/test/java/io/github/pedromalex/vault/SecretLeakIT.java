package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.pedromalex.vault.support.IntegrationTest;
import io.github.pedromalex.vault.support.TestClients;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.logging.LogLevel;
import org.springframework.boot.logging.LoggingSystem;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * T7: a known secret value goes through create, read and every kind of failure, and never shows up in
 * the captured log or in any response but the read that asks for it. The same holds for an issued API key.
 *
 * <p>The loggers of the vault and of Spring's web layer run at TRACE here, the level an operator turns on
 * to debug a request, so the test also covers what the framework writes about request and response
 * bodies. The servlet container's wire-level loggers are left alone: they print raw socket bytes, and no
 * code in the vault can mask those.
 */
@IntegrationTest
@ExtendWith(OutputCaptureExtension.class)
class SecretLeakIT {

    private static final List<String> VERBOSE_LOGGERS = List.of(
            "io.github.pedromalex.vault", "org.springframework.web", "org.springframework.http");

    private final HttpClient http = HttpClient.newHttpClient();
    private final String secret = "leak-marker-" + UUID.randomUUID();
    private final List<HttpResponse<String>> mustNotCarryTheValue = new ArrayList<>();

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcClient jdbc;

    @Autowired
    private LoggingSystem loggingSystem;

    /** The key sent with each request: a client key for secrets, the admin key for admin routes. */
    private String apiKey;

    @BeforeEach
    void logEverythingTheVaultAndSpringWebSay() throws Exception {
        apiKey = TestClients.register(port, "client", "leak/*").apiKey();
        VERBOSE_LOGGERS.forEach(name -> loggingSystem.setLogLevel(name, LogLevel.TRACE));
    }

    @AfterEach
    void restoreTheConfiguredLevels() {
        VERBOSE_LOGGERS.forEach(name -> loggingSystem.setLogLevel(name, null));
    }

    @Test
    void aSecretValueNeverReachesTheLogOrAnErrorResponse(CapturedOutput output) throws Exception {
        String path = "leak/" + UUID.randomUUID();
        String other = "leak/" + UUID.randomUUID();

        // Only a read hands the value back; storing and listing never echo it.
        expectStatus(put(path, json(secret)), 201);
        expectStatus(put(path, json(secret + "-v2")), 201);
        expectStatus(send("GET", "/v1/secrets?prefix=leak"), 200);
        assertThat(send("GET", "/v1/secrets/" + path).body()).contains(secret);
        assertThat(send("GET", "/v1/secrets/" + path + "?version=1").body()).contains(secret);

        // Every failure the API can give, each with the secret in the request body. Never in the URL:
        // paths and queries are not secret, proxies and access logs keep them anyway.
        expectStatus(put(path, json(secret + "a".repeat(64 * 1024))), 400);
        expectStatus(put(path, "{\"value\": " + secret + "}"), 400);
        expectStatus(put(path, "{\"value\": \"" + secret + "\""), 400);
        expectStatus(put(path, "{\"value\": [\"" + secret + "\"]}"), 400);
        expectStatus(put(path, json(secret + "\\x")), 400);
        expectStatus(put("leak/bad path", json(secret)), 400);
        expectStatus(put(path, json(secret + "b".repeat(512 * 1024))), 413);
        expectStatus(send("PUT", "/v1/secrets/" + path, "text/plain", secret), 415);
        expectStatus(send("POST", "/v1/secrets/" + path, "application/json", json(secret)), 405);
        expectStatus(send("GET", "/v1/secrets/" + path + "?version=abc"), 400);
        expectStatus(send("PUT", "/v1/nothing/here", "application/json", json(secret)), 404);

        // A tampered record fails its integrity check while the value is being decrypted.
        put(other, json("other-value"));
        jdbc.sql("""
                update secret_version v set ciphertext = s.ciphertext, wrapped_dek = s.wrapped_dek
                from secret_version s
                where v.secret_id = (select id from secret where path = :victim) and v.version = 2
                  and s.secret_id = (select id from secret where path = :source)
                """).param("victim", path).param("source", other).update();
        expectStatus(send("GET", "/v1/secrets/" + path), 500);

        // Proves the capture works: the requests themselves are in the log, only the value is not.
        assertThat(output.getAll()).contains(path);
        assertThat(output.getAll()).doesNotContain(secret);
        for (HttpResponse<String> response : mustNotCarryTheValue) {
            assertThat(response.body())
                    .as("response to %s %s", response.request().method(), response.request().uri())
                    .doesNotContain(secret)
                    .doesNotContain("Exception", "trace", "\tat ");
        }
    }

    /** Neither when the key is issued, nor when it is sent, accepted, refused for its scope or revoked. */
    @Test
    void anApiKeyNeverReachesTheLog(CapturedOutput output) throws Exception {
        String adminKey = TestClients.adminKey(port);
        String name = "leak-" + UUID.randomUUID().toString().substring(0, 8);

        apiKey = adminKey;
        HttpResponse<String> issued = send("POST", "/v1/admin/clients", "application/json",
                "{\"name\": \"" + name + "\", \"scope\": \"client\"}");
        Matcher key = Pattern.compile("\"apiKey\":\"([^\"]+)\"").matcher(issued.body());
        Matcher id = Pattern.compile("\"id\":\"([^\"]+)\"").matcher(issued.body());
        assertThat(issued.statusCode()).isEqualTo(201);
        assertThat(key.find()).isTrue();
        assertThat(id.find()).isTrue();

        apiKey = key.group(1);
        expectStatus(send("GET", "/v1/secrets?prefix=leak"), 200);
        expectStatus(send("POST", "/v1/admin/clients", "application/json", "{\"name\": \"x\", \"scope\": \"admin\"}"), 403);
        apiKey = adminKey;
        expectStatus(send("DELETE", "/v1/admin/clients/" + id.group(1) + "/key"), 204);
        apiKey = key.group(1);
        expectStatus(send("GET", "/v1/secrets"), 401);

        assertThat(output.getAll()).contains("/v1/admin/clients").doesNotContain(key.group(1)).doesNotContain(adminKey);
        for (HttpResponse<String> response : mustNotCarryTheValue) {
            assertThat(response.body()).doesNotContain(key.group(1)).doesNotContain(adminKey);
        }
    }

    private void expectStatus(HttpResponse<String> response, int status) {
        assertThat(response.statusCode()).as("status of %s", response.request().uri()).isEqualTo(status);
        mustNotCarryTheValue.add(response);
    }

    private static String json(String value) {
        return "{\"value\": \"" + value + "\"}";
    }

    private HttpResponse<String> put(String path, String body) throws Exception {
        return send("PUT", "/v1/secrets/" + path.replace(" ", "%20"), "application/json", body);
    }

    private HttpResponse<String> send(String method, String pathAndQuery) throws Exception {
        return http.send(HttpRequest.newBuilder(uri(pathAndQuery))
                        .header("Authorization", "Bearer " + apiKey)
                        .method(method, HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> send(String method, String pathAndQuery, String contentType, String body)
            throws Exception {
        return http.send(HttpRequest.newBuilder(uri(pathAndQuery))
                        .header("Authorization", "Bearer " + apiKey)
                        .header("Content-Type", contentType)
                        .method(method, HttpRequest.BodyPublishers.ofString(body))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private URI uri(String pathAndQuery) {
        return URI.create("http://localhost:" + port + pathAndQuery);
    }
}
