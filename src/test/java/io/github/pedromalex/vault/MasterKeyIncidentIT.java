package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import io.github.pedromalex.vault.adapters.out.crypto.TinkDataKeyWrapper;
import io.github.pedromalex.vault.adapters.out.crypto.TinkValueCipher;
import io.github.pedromalex.vault.adapters.out.keys.FileMasterKeyProvider;
import io.github.pedromalex.vault.application.RespondToIncident;
import io.github.pedromalex.vault.domain.AssociatedData;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.SecretId;
import io.github.pedromalex.vault.domain.SecretIntegrityException;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.WrappedDataKey;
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
import java.util.List;
import java.util.Map;
import java.util.UUID;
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
 * T3, ADR-0002: the response to a leaked master key through the API, with the real crypto. The operator promotes a
 * new KEK key and restarts the vault; an admin starts the flow, and every version gets a new data key and a new
 * ciphertext, even across a restart midway. Whoever kept the old keyset and a dump of the old rows then opens
 * nothing stored, and the end lists the paths whose owners must change their values.
 *
 * <p>The flow walks every row of the database, so this class gets a context of its own, whose worker never wakes
 * up; the flow runs on more vaults started on the same database with the keyset of two keys.
 */
@IntegrationTest
@TestPropertySource(properties = "vault.kek-rotation.poll-interval=1h")
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@DirtiesContext
class MasterKeyIncidentIT {

    private static final int SECRETS = 5;
    private static final int BATCH_SIZE = 3;

    /** The keyset with the old key and the new primary, kept from one ordered test to the next. */
    private static Path twoKeys;

    private final HttpClient http = HttpClient.newHttpClient();

    /** A version as a dump of the database holds it, before the flow. */
    private record DumpedVersion(UUID secretId, int version, byte[] ciphertext, byte[] wrappedKey, int kekKeyId) {

        AssociatedData associatedData() {
            return AssociatedData.of(new SecretId(secretId), version);
        }
    }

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
    void onlyAdminsStartOrFollowAnIncident() throws Exception {
        String client = TestClients.register(port, "client", "only/*").apiKey();

        for (String method : List.of("GET", "POST")) {
            assertThat(send(port, method, "/v1/admin/kek/incident", client).statusCode()).as(method).isEqualTo(403);
            assertThat(send(port, method, "/v1/admin/kek/incident", null).statusCode()).as(method).isEqualTo(401);
        }
        Map<String, Object> progress = progress(port, TestClients.adminKey(port));
        assertThat(progress).containsEntry("status", "none").containsEntry("affectedPaths", List.of());
        // This context runs on a keyset of one key: no new key was promoted, so there is nothing to wrap with.
        HttpResponse<String> refused = send(port, "POST", "/v1/admin/kek/incident", TestClients.adminKey(port));
        assertThat(refused.statusCode()).isEqualTo(409);
        assertThat(parse(refused.body())).containsEntry("error", "no_new_master_key");
    }

    @Test
    @Order(2)
    void afterTheFlowTheOldKekAndTheOldDataKeysOpenNoStoredValue() throws Exception {
        TestClients.Issued owner = TestClients.register(port, "client", "leak/*");
        for (int i = 0; i < SECRETS; i++) {
            assertThat(put(owner, i, value(i)).statusCode()).isEqualTo(201);
        }
        assertThat(put(owner, 0, "leak-value-0-v2").statusCode()).isEqualTo(201);
        List<DumpedVersion> dump = dump();
        Path oldKeyset = Path.of(environment.getRequiredProperty("VAULT_MASTER_KEYSET_PATH"));
        twoKeys = keysetWithNewPrimary(oldKeyset);
        String admin = TestClients.adminKey(port);

        try (ConfigurableApplicationContext vault = startVault(twoKeys, "1h")) {
            HttpResponse<String> started = send(portOf(vault), "POST", "/v1/admin/kek/incident", admin);
            assertThat(started.statusCode()).isEqualTo(202);
            assertThat(parse(started.body())).containsEntry("status", "running");
            // One batch, as the worker would run, and then the vault stops.
            vault.getBean(RespondToIncident.class).resealNextBatch();
        }

        Map<String, Object> progress;
        try (ConfigurableApplicationContext vault = startVault(twoKeys, "100ms")) {
            int vaultPort = portOf(vault);
            Instant deadline = Instant.now().plus(Duration.ofSeconds(30));
            progress = progress(vaultPort, admin);
            while (!"finished".equals(progress.get("status")) && Instant.now().isBefore(deadline)) {
                Thread.sleep(100);
                progress = progress(vaultPort, admin);
            }
            assertThat(read(vaultPort, owner, 0)).isEqualTo("leak-value-0-v2");
            assertThat(read(vaultPort, owner, 3)).isEqualTo(value(3));
        }

        assertThat(progress).containsEntry("status", "finished").containsEntry("skipped", 0);
        assertThat(progress.get("affectedPaths")).isEqualTo(List.of(
                "leak/key0", "leak/key1", "leak/key2", "leak/key3", "leak/key4"));
        assertTheOldKeysOpenNothingStored(oldKeyset, dump);
        List<Tuple> entries = incidentEntries();
        assertThat(entries.getFirst()).isEqualTo(tuple("START_KEK_INCIDENT", null, adminId()));
        assertThat(entries.getLast()).isEqualTo(tuple("FINISH_KEK_INCIDENT", null, adminId()));
        assertThat(entries.subList(1, entries.size() - 1)).extracting(entry -> entry.toList().get(1))
                .containsExactlyInAnyOrder("leak/key0", "leak/key1", "leak/key2", "leak/key3", "leak/key4");
    }

    @Test
    @Order(3)
    void aRoutineRotationCannotStartWhileAnIncidentRuns() throws Exception {
        String admin = TestClients.adminKey(port);
        try (ConfigurableApplicationContext vault = startVault(twoKeys, "1h")) {
            int vaultPort = portOf(vault);
            assertThat(send(vaultPort, "POST", "/v1/admin/kek/incident", admin).statusCode()).isEqualTo(202);

            HttpResponse<String> rotation = send(vaultPort, "POST", "/v1/admin/kek/rotate", admin);

            assertThat(rotation.statusCode()).isEqualTo(409);
            assertThat(parse(rotation.body())).containsEntry("error", "incident_in_progress");
        }
    }

    /**
     * The attacker's view: the old keyset unwraps every old data key, and each old data key still opens its old
     * ciphertext, which proves the dump is usable; yet none opens what is stored now.
     */
    private void assertTheOldKeysOpenNothingStored(Path oldKeyset, List<DumpedVersion> dump) {
        TinkDataKeyWrapper oldKek = new TinkDataKeyWrapper(FileMasterKeyProvider.load(oldKeyset.toString()).current());
        TinkValueCipher cipher = new TinkValueCipher();
        Map<String, DumpedVersion> now = byVersion(dump());
        assertThat(now).hasSameSizeAs(dump);
        for (DumpedVersion old : dump) {
            DumpedVersion current = now.get(old.secretId() + ":" + old.version());
            assertThat(current.kekKeyId()).isNotEqualTo(old.kekKeyId());
            try (DataKey leaked = oldKek.unwrap(new WrappedDataKey(old.wrappedKey(), old.kekKeyId()),
                    old.associatedData())) {
                try (SensitiveValue opened = cipher.decrypt(leaked, old.ciphertext(), old.associatedData())) {
                    assertThat(opened.reveal()).isNotEmpty();
                }
                assertThatThrownBy(() -> cipher.decrypt(leaked, current.ciphertext(), current.associatedData()))
                        .isInstanceOf(SecretIntegrityException.class);
            }
            assertThatThrownBy(() -> oldKek.unwrap(new WrappedDataKey(current.wrappedKey(), current.kekKeyId()),
                    current.associatedData())).isInstanceOf(SecretIntegrityException.class);
        }
    }

    private List<DumpedVersion> dump() {
        return jdbc.sql("select secret_id, version, ciphertext, wrapped_dek, kek_key_id from secret_version")
                .query((row, n) -> new DumpedVersion(row.getObject("secret_id", UUID.class), row.getInt("version"),
                        row.getBytes("ciphertext"), row.getBytes("wrapped_dek"), row.getInt("kek_key_id")))
                .list();
    }

    private static Map<String, DumpedVersion> byVersion(List<DumpedVersion> versions) {
        return versions.stream().collect(java.util.stream.Collectors.toMap(
                version -> version.secretId() + ":" + version.version(), version -> version));
    }

    private ConfigurableApplicationContext startVault(Path keyset, String pollInterval) {
        return AnotherVault.start(dataSource, environment, Map.of(
                "VAULT_MASTER_KEYSET_PATH", keyset.toString(),
                "vault.kek-rotation.batch-size", Integer.toString(BATCH_SIZE),
                "vault.kek-rotation.poll-interval", pollInterval,
                "vault.rate-limit.ip.max-failures", "100000",
                "vault.rate-limit.client.max-requests", "100000"));
    }

    private static Path keysetWithNewPrimary(Path current) throws Exception {
        String rotated = TestKeysets.withNewPrimary(Files.readString(current, StandardCharsets.UTF_8));
        Path file = TestKeysets.writeFile(current.getParent(), rotated, "r--------");
        file.toFile().deleteOnExit();
        return file;
    }

    private List<Tuple> incidentEntries() {
        return jdbc.sql("""
                select operation, path, client_id from audit_entry
                where operation in ('START_KEK_INCIDENT', 'FINISH_KEK_INCIDENT', 'INCIDENT_AFFECTED_PATH')
                order by sequence
                """)
                .query((row, n) -> tuple(row.getString("operation"), row.getString("path"),
                        row.getObject("client_id", UUID.class).toString()))
                .list();
    }

    /** The first admin, whose key starts the flow. */
    private String adminId() throws Exception {
        return (String) parse(TestBootstrap.firstBootstrap(port).body()).get("id");
    }

    private HttpResponse<String> put(TestClients.Issued owner, int i, String value) throws Exception {
        return send(port, "PUT", path(i), owner.apiKey(), "{\"value\": \"" + value + "\"}");
    }

    private String read(int vaultPort, TestClients.Issued owner, int i) throws Exception {
        HttpResponse<String> response = send(vaultPort, "GET", path(i), owner.apiKey());
        assertThat(response.statusCode()).as(path(i)).isEqualTo(200);
        return (String) parse(response.body()).get("value");
    }

    private Map<String, Object> progress(int vaultPort, String admin) throws Exception {
        HttpResponse<String> response = send(vaultPort, "GET", "/v1/admin/kek/incident", admin);
        assertThat(response.statusCode()).isEqualTo(200);
        return parse(response.body());
    }

    private static int portOf(ConfigurableApplicationContext vault) {
        return ((WebServerApplicationContext) vault).getWebServer().getPort();
    }

    private static String path(int i) {
        return "/v1/secrets/leak/key" + i;
    }

    private static String value(int i) {
        return "leak-value-" + i;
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
