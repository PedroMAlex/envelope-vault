package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.Mac;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.mac.MacConfig;
import io.github.pedromalex.vault.domain.AuditEntry;
import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditMac;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.AuditOutcome;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.support.AuditKeysetTestConfiguration;
import io.github.pedromalex.vault.support.IntegrationTest;
import io.github.pedromalex.vault.support.TestClients;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * T6, ADR-0004: every secret operation leaves an entry in one linear HMAC chain, written in the operation's
 * own transaction, and an operation whose entry cannot be written does not happen.
 */
@IntegrationTest
class AuditTrailIT {

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcClient jdbc;

    @Test
    void concurrentOperationsProduceOneLinearAndValidChain() throws Exception {
        String shared = "audit/" + UUID.randomUUID();
        List<TestClients.Issued> clients = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            clients.add(TestClients.register(port, "client", "audit/*"));
        }
        List<Callable<HttpResponse<String>>> operations = new ArrayList<>();
        for (int round = 0; round < 10; round++) {
            for (TestClients.Issued client : clients) {
                String own = "audit/" + UUID.randomUUID();
                operations.add(() -> send("PUT", "/v1/secrets/" + shared, client.apiKey(), "{\"value\": \"s\"}"));
                operations.add(() -> send("PUT", "/v1/secrets/" + own, client.apiKey(), "{\"value\": \"o\"}"));
                operations.add(() -> send("GET", "/v1/secrets/" + shared, client.apiKey(), null));
                operations.add(() -> send("GET", "/v1/secrets?prefix=audit", client.apiKey(), null));
                operations.add(() -> send("GET", "/v1/secrets/hr/not-mine", client.apiKey(), null));
            }
        }

        List<HttpResponse<String>> responses = new ArrayList<>();
        try (ExecutorService pool = Executors.newFixedThreadPool(16)) {
            for (Future<HttpResponse<String>> future : pool.invokeAll(operations)) {
                responses.add(future.get());
            }
        }

        // Writers racing on one path may lose twice and get 409; such an attempt is rolled back, entry included.
        assertThat(responses).allSatisfy(response ->
                assertThat(response.statusCode()).as(response.request().uri().toString()).isIn(200, 201, 404, 409));
        long audited = responses.stream().filter(response -> response.statusCode() != 409).count();
        Set<UUID> ids = Set.copyOf(clients.stream().map(client -> UUID.fromString(client.id())).toList());
        List<StoredEntry> chain = readChain();
        assertThat(chain.stream().filter(entry -> ids.contains(entry.event().client().value())).count())
                .isEqualTo(audited);
        assertChainIsLinearAndValid(chain);
    }

    @Test
    void aDeniedReadIsRecordedWithItsRealReasonWhileTheCallerSeesNotFound() throws Exception {
        TestClients.Issued client = TestClients.register(port, "client", "audit/*");

        HttpResponse<String> denied = send("GET", "/v1/secrets/hr/salaries", client.apiKey(), null);
        HttpResponse<String> missing = send("GET", "/v1/secrets/audit/" + UUID.randomUUID(), client.apiKey(), null);

        assertThat(denied.statusCode()).isEqualTo(404);
        assertThat(missing.body()).isEqualTo(denied.body());
        List<AuditEvent> events = readChain().stream().map(StoredEntry::event)
                .filter(event -> event.client().value().toString().equals(client.id()))
                .toList();
        assertThat(events).extracting(AuditEvent::operation, AuditEvent::outcome).containsExactly(
                tuple(AuditOperation.READ, AuditOutcome.DENIED),
                tuple(AuditOperation.READ, AuditOutcome.NOT_FOUND));
        assertThat(events.getFirst().path()).hasValue(SecretPath.of("hr/salaries"));
    }

    @Test
    void whenTheEntryCannotBeWrittenTheReadIsDeniedAndTheWriteUndone() throws Exception {
        String key = TestClients.register(port, "client", "audit/*").apiKey();
        String path = "/v1/secrets/audit/" + UUID.randomUUID();
        assertThat(send("PUT", path, key, "{\"value\": \"first-value\"}").statusCode()).isEqualTo(201);
        long headBefore = headSequence();

        HttpResponse<String> read;
        HttpResponse<String> write;
        HttpResponse<String> deniedRead;
        breakAuditWrites();
        try {
            read = send("GET", path, key, null);
            write = send("PUT", path, key, "{\"value\": \"second-value\"}");
            deniedRead = send("GET", "/v1/secrets/hr/salaries", key, null);
        } finally {
            repairAuditWrites();
        }

        assertThat(read.statusCode()).isEqualTo(500);
        assertThat(read.body()).doesNotContain("first-value");
        assertThat(write.statusCode()).isEqualTo(500);
        assertThat(deniedRead.statusCode()).isEqualTo(500);
        assertThat(headSequence()).isEqualTo(headBefore);
        HttpResponse<String> after = send("GET", path, key, null);
        assertThat(after.body()).contains("\"value\":\"first-value\"").contains("\"version\":1");
        assertChainIsLinearAndValid(readChain());
    }

    /** A trigger makes every insert into the trail fail, as a full disk or a broken table would. */
    private void breakAuditWrites() {
        jdbc.sql("""
                create function audit_test_refuse() returns trigger language plpgsql as $$
                begin
                    raise exception 'audit writes are broken for this test';
                end
                $$""").update();
        jdbc.sql("create trigger audit_test_refuse before insert on audit_entry "
                + "for each row execute function audit_test_refuse()").update();
    }

    private void repairAuditWrites() {
        jdbc.sql("drop trigger if exists audit_test_refuse on audit_entry").update();
        jdbc.sql("drop function if exists audit_test_refuse()").update();
    }

    private long headSequence() {
        return jdbc.sql("select sequence from audit_head").query(Long.class).single();
    }

    private record StoredEntry(long sequence, AuditEvent event, OffsetDateTime occurredAt, byte[] previousMac,
            byte[] mac) {
    }

    private List<StoredEntry> readChain() {
        return jdbc.sql("""
                select sequence, occurred_at, client_id, operation, path, version, subject_id, policy, outcome,
                       previous_mac, mac
                from audit_entry order by sequence
                """)
                .query((row, n) -> {
                    UUID subject = row.getObject("subject_id", UUID.class);
                    AuditEvent event = new AuditEvent(new ClientId(row.getObject("client_id", UUID.class)),
                            AuditOperation.valueOf(row.getString("operation")),
                            Optional.ofNullable(row.getString("path")).map(SecretPath::of),
                            Optional.ofNullable(row.getObject("version", Integer.class)),
                            Optional.ofNullable(subject).map(ClientId::new),
                            Optional.ofNullable(row.getString("policy")).map(PathPolicy::parse),
                            AuditOutcome.valueOf(row.getString("outcome")));
                    return new StoredEntry(row.getLong("sequence"), event,
                            row.getObject("occurred_at", OffsetDateTime.class),
                            row.getBytes("previous_mac"), row.getBytes("mac"));
                })
                .list();
    }

    /**
     * Checks the chain from its first entry with Tink directly, not through the vault's own adapter: sequences
     * without gaps, each entry linked to the MAC before it, each MAC valid under the audit key, and the head
     * pointing at the last entry.
     */
    private void assertChainIsLinearAndValid(List<StoredEntry> chain) throws Exception {
        MacConfig.register();
        Mac mac = TinkJsonProtoKeysetFormat.parseKeyset(AuditKeysetTestConfiguration.KEYSET_JSON,
                        RegistryConfiguration.get(), InsecureSecretKeyAccess.get())
                .getPrimitive(RegistryConfiguration.get(), Mac.class);
        AuditMac previous = AuditMac.INITIAL;
        for (int i = 0; i < chain.size(); i++) {
            StoredEntry entry = chain.get(i);
            assertThat(entry.sequence()).as("sequence at position %d", i).isEqualTo(i + 1);
            assertThat(new AuditMac(entry.previousMac())).as("link of entry %d", entry.sequence()).isEqualTo(previous);
            byte[] input = AuditEntry.macInput(entry.sequence(), entry.occurredAt().toInstant(), entry.event(), previous);
            mac.verifyMac(entry.mac(), input);
            previous = new AuditMac(entry.mac());
        }
        assertThat(headSequence()).isEqualTo(chain.size());
        byte[] headMac = jdbc.sql("select mac from audit_head").query(byte[].class).single();
        assertThat(new AuditMac(headMac)).isEqualTo(previous);
    }

    private HttpResponse<String> send(String method, String path, String key, String json) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("Authorization", "Bearer " + key);
        if (json == null) {
            request.method(method, HttpRequest.BodyPublishers.noBody());
        } else {
            request.header("Content-Type", "application/json")
                    .method(method, HttpRequest.BodyPublishers.ofString(json));
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }
}
