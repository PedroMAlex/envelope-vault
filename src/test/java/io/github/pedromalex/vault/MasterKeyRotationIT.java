package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import io.github.pedromalex.vault.application.RotateMasterKey;
import io.github.pedromalex.vault.support.AnotherVault;
import io.github.pedromalex.vault.support.IntegrationTest;
import io.github.pedromalex.vault.support.TestBootstrap;
import io.github.pedromalex.vault.support.TestClients;
import io.github.pedromalex.vault.support.TestKeysets;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import javax.sql.DataSource;
import org.assertj.core.groups.Tuple;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.json.JsonParserFactory;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.web.server.context.WebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;

/**
 * T3, ADR-0002: a routine rotation of the master key through the API. The operator adds a key to the keyset, makes
 * it the primary and restarts the vault; an admin starts the rotation, and every data key ends up wrapped by the new
 * key, a batch at a time, while reads keep returning the right values and no ciphertext changes. A vault stopped
 * midway goes on from where it was after the next start.
 *
 * <p>This class rotates every row of its database, so it gets a context of its own. That context keeps the keyset
 * with the old key only, and its worker never wakes up; the rotation runs on more vaults started on the same
 * database with the keyset of two keys, and closed to play a restart.
 */
@IntegrationTest
@TestPropertySource(properties = "vault.kek-rotation.poll-interval=1h")
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@DirtiesContext
class MasterKeyRotationIT {

    private static final int SECRETS = 7;
    private static final int BATCH_SIZE = 3;

    /** The keyset with the old key and the new primary, kept from one ordered test to the next. */
    private static Path twoKeys;

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcClient jdbc;

    @Autowired
    private DataSource dataSource;

    @Autowired
    private Environment environment;

    @Test
    @Order(1)
    void onlyAdminsStartOrFollowARotation() throws Exception {
        String client = TestClients.register(port, "client", "only/*").apiKey();

        for (String method : List.of("GET", "POST")) {
            assertThat(send(port, method, "/v1/admin/kek/rotate", client).statusCode()).as(method).isEqualTo(403);
            assertThat(send(port, method, "/v1/admin/kek/rotate", null).statusCode()).as(method).isEqualTo(401);
        }
        Map<String, Object> progress = progress(port, TestClients.adminKey(port));
        assertThat(progress.get("status")).isEqualTo("none");
        assertThat(progress.get("targetKeyId")).isNull();
    }

    @Test
    @Order(2)
    void aRotationInterruptedByARestartEndsWithEveryDataKeyOnTheNewKey() throws Exception {
        TestClients.Issued owner = TestClients.register(port, "client", "rotation/*");
        for (int i = 0; i < SECRETS; i++) {
            assertThat(send(port, "PUT", path(i), owner.apiKey(), "{\"value\": \"" + value(i) + "\"}").statusCode())
                    .isEqualTo(201);
        }
        Map<String, String> ciphertexts = column("ciphertext");
        Map<String, String> wrappedKeys = column("wrapped_dek");
        int oldKey = jdbc.sql("select distinct kek_key_id from secret_version").query(Integer.class).single();
        twoKeys = keysetWithNewPrimary();

        // The operator restarted the vault on the keyset with the new primary; an admin starts the rotation.
        int newKey;
        try (ConfigurableApplicationContext vault = startVault(twoKeys, "1h")) {
            int vaultPort = portOf(vault);
            String admin = TestClients.adminKey(port);
            HttpResponse<String> started = send(vaultPort, "POST", "/v1/admin/kek/rotate", admin);
            assertThat(started.statusCode()).isEqualTo(202);
            Map<String, Object> progress = parse(started.body());
            newKey = number(progress.get("primaryKeyId"));
            assertThat(newKey).isNotEqualTo(oldKey);
            assertThat(progress).containsEntry("status", "running").containsEntry("remaining", SECRETS);
            assertThat(number(progress.get("targetKeyId"))).isEqualTo(newKey);

            // One batch, as the worker would run, and then the vault stops.
            vault.getBean(RotateMasterKey.class).rewrapNextBatch();

            assertThat(progress(vaultPort, admin)).containsEntry("remaining", SECRETS - BATCH_SIZE);
            assertReadsReturnTheRightValues(vaultPort, owner);
        }

        // The next start goes on by itself, and reads keep working while it does.
        try (ConfigurableApplicationContext vault = startVault(twoKeys, "100ms")) {
            int vaultPort = portOf(vault);
            String admin = TestClients.adminKey(port);
            Instant deadline = Instant.now().plus(Duration.ofSeconds(30));
            Map<String, Object> progress = progress(vaultPort, admin);
            while (!"finished".equals(progress.get("status")) && Instant.now().isBefore(deadline)) {
                assertReadsReturnTheRightValues(vaultPort, owner);
                progress = progress(vaultPort, admin);
            }

            assertThat(progress).containsEntry("status", "finished").containsEntry("remaining", 0);
            assertThat(progress.get("versionsByKeyId")).isEqualTo(Map.of(Integer.toString(newKey), SECRETS));
            assertReadsReturnTheRightValues(vaultPort, owner);
        }
        assertThat(jdbc.sql("select kek_key_id from secret_version").query(Integer.class).list())
                .hasSize(SECRETS).containsOnly(newKey);
        assertThat(column("ciphertext")).isEqualTo(ciphertexts);
        Map<String, String> rewrapped = column("wrapped_dek");
        assertThat(rewrapped.keySet()).isEqualTo(wrappedKeys.keySet());
        assertThat(rewrapped).allSatisfy((version, wrapped) -> assertThat(wrapped).isNotEqualTo(wrappedKeys.get(version)));
        assertThat(rotationEntries()).containsExactly(
                tuple("START_KEK_ROTATION", adminId()), tuple("FINISH_KEK_ROTATION", adminId()));
    }

    @Test
    @Order(3)
    void theOldKeyIsDisabledOnceUnreferencedAndItsDestructionRecordedWhenTheKeysetLosesIt() throws Exception {
        String admin = TestClients.adminKey(port);
        int oldKey;
        try (ConfigurableApplicationContext vault = startVault(twoKeys, "100ms")) {
            int vaultPort = portOf(vault);
            Instant deadline = Instant.now().plus(Duration.ofSeconds(30));
            Map<String, Object> retired = onlyRetiredKey(progress(vaultPort, admin));
            while (!"disabled".equals(retired.get("stage")) && Instant.now().isBefore(deadline)) {
                Thread.sleep(100);
                retired = onlyRetiredKey(progress(vaultPort, admin));
            }
            oldKey = number(retired.get("keyId"));

            assertThat(retired).containsEntry("stage", "disabled").containsEntry("destroyedAt", null);
            Instant disabledAt = Instant.parse((String) retired.get("disabledAt"));
            assertThat(Instant.parse((String) retired.get("destroyableAt"))).isEqualTo(disabledAt.plus(Duration.ofDays(7)));
        }

        // The operator removes the old key from the keyset file and restarts the vault.
        Path newKeyOnly = TestKeysets.writeFile(twoKeys.getParent(),
                TestKeysets.without(Files.readString(twoKeys, StandardCharsets.UTF_8), oldKey), "r--------");
        newKeyOnly.toFile().deleteOnExit();
        try (ConfigurableApplicationContext vault = startVault(newKeyOnly, "1h")) {
            Map<String, Object> retired = onlyRetiredKey(progress(portOf(vault), admin));
            assertThat(retired).containsEntry("keyId", oldKey).containsEntry("stage", "destroyed");
            assertThat(retired.get("destroyedAt")).isNotNull();
        }
        assertThat(retirementEntries()).containsExactly(
                tuple("DISABLE_KEK_KEY", adminId()), tuple("DESTROY_KEK_KEY", adminId()));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> onlyRetiredKey(Map<String, Object> progress) {
        List<Map<String, Object>> retired = (List<Map<String, Object>>) progress.get("retiredKeys");
        assertThat(retired).hasSize(1);
        return retired.getFirst();
    }

    private ConfigurableApplicationContext startVault(Path keyset, String pollInterval) {
        return AnotherVault.start(dataSource, environment, Map.of(
                "VAULT_MASTER_KEYSET_PATH", keyset.toString(),
                "vault.kek-rotation.batch-size", Integer.toString(BATCH_SIZE),
                "vault.kek-rotation.poll-interval", pollInterval,
                "vault.rate-limit.ip.max-failures", "100000",
                "vault.rate-limit.client.max-requests", "100000"));
    }

    private Path keysetWithNewPrimary() throws Exception {
        Path current = Path.of(environment.getRequiredProperty("VAULT_MASTER_KEYSET_PATH"));
        String rotated = TestKeysets.withNewPrimary(Files.readString(current, StandardCharsets.UTF_8));
        Path file = TestKeysets.writeFile(current.getParent(), rotated, "r--------");
        file.toFile().deleteOnExit();
        return file;
    }

    private void assertReadsReturnTheRightValues(int vaultPort, TestClients.Issued owner) throws Exception {
        for (int i = 0; i < SECRETS; i++) {
            HttpResponse<String> read = send(vaultPort, "GET", path(i), owner.apiKey());
            assertThat(read.statusCode()).as(path(i)).isEqualTo(200);
            assertThat(parse(read.body())).as(path(i)).containsEntry("value", value(i));
        }
    }

    /** One column of every stored version, in hex, by secret and version. */
    private Map<String, String> column(String name) {
        return jdbc.sql("select secret_id, version, " + name + " as bytes from secret_version")
                .query((row, n) -> Map.entry(row.getObject("secret_id", UUID.class) + ":" + row.getInt("version"),
                        HexFormat.of().formatHex(row.getBytes("bytes"))))
                .list().stream()
                .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue));
    }

    private List<Tuple> rotationEntries() {
        return entries("'START_KEK_ROTATION', 'FINISH_KEK_ROTATION'");
    }

    private List<Tuple> retirementEntries() {
        return entries("'DISABLE_KEK_KEY', 'DESTROY_KEK_KEY'");
    }

    private List<Tuple> entries(String operations) {
        return jdbc.sql("select operation, client_id from audit_entry where operation in (" + operations
                        + ") order by sequence")
                .query((row, n) -> tuple(row.getString("operation"), row.getObject("client_id", UUID.class).toString()))
                .list();
    }

    /** The first admin, whose key starts the rotation. */
    private String adminId() throws Exception {
        return (String) parse(TestBootstrap.firstBootstrap(port).body()).get("id");
    }

    private Map<String, Object> progress(int vaultPort, String admin) throws Exception {
        HttpResponse<String> response = send(vaultPort, "GET", "/v1/admin/kek/rotate", admin);
        assertThat(response.statusCode()).isEqualTo(200);
        return parse(response.body());
    }

    private static int portOf(ConfigurableApplicationContext vault) {
        return ((WebServerApplicationContext) vault).getWebServer().getPort();
    }

    private static String path(int i) {
        return "/v1/secrets/rotation/key" + i;
    }

    private static String value(int i) {
        return "rotation-value-" + i;
    }

    private static int number(Object json) {
        return ((Number) json).intValue();
    }

    private static Map<String, Object> parse(String json) {
        return JsonParserFactory.getJsonParser().parseMap(json);
    }

    private HttpResponse<String> send(int vaultPort, String method, String path, String key) throws Exception {
        return send(vaultPort, method, path, key, null);
    }

    private HttpResponse<String> send(int vaultPort, String method, String path, String key, String json)
            throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + vaultPort + path));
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
}
