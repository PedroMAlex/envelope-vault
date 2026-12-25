package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;

import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.Mac;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.mac.MacConfig;
import com.zaxxer.hikari.HikariDataSource;
import io.github.pedromalex.vault.adapters.in.scheduling.AuditCheckpointPublisher;
import io.github.pedromalex.vault.adapters.out.persistence.JdbcAuditChainRepository;
import io.github.pedromalex.vault.application.AuditTrail;
import io.github.pedromalex.vault.domain.AuditEntry;
import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.AuditOutcome;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.AuditMac;
import io.github.pedromalex.vault.support.IntegrationTest;
import io.github.pedromalex.vault.support.TestClients;
import io.github.pedromalex.vault.support.TestKeysets;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Objects;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.sql.DataSource;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.json.JsonParserFactory;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.config.IntervalTask;
import org.springframework.scheduling.config.ScheduledTaskHolder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * T6, ADR-0004, items 5 and 6: the head of the audit chain goes to the log on a schedule and at shutdown, and a
 * checkpoint taken from the log catches an insider who edits, removes or cuts off entries in the database
 * without the audit key.
 *
 * <p>The tests tamper with the chain, so the class gets a context of its own, and with it a database of its
 * own; each test puts the chain back as it found it. The interval differs from the default, which proves it is
 * configurable. The last test starts a second vault on the same database and shuts it down.
 */
@IntegrationTest
@TestPropertySource(properties = "vault.audit.checkpoint-interval=2h")
@ExtendWith(OutputCaptureExtension.class)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@DirtiesContext
class AuditCheckpointIT {

    private static final Pattern CHECKPOINT = Pattern.compile("audit checkpoint seq=(\\d+) head=([0-9a-f]+)");

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcClient jdbc;

    @Autowired
    private AuditCheckpointPublisher publisher;

    @Autowired
    private List<ScheduledTaskHolder> scheduledTasks;

    @Autowired
    private DataSource dataSource;

    @Autowired
    private Environment environment;

    private record Checkpoint(long seq, String head) {
    }

    @Test
    @Order(1)
    void theCheckpointIsPublishedOnTheConfiguredInterval() {
        List<IntervalTask> checkpointTasks = scheduledTasks.stream()
                .flatMap(holder -> holder.getScheduledTasks().stream())
                .map(scheduled -> scheduled.getTask())
                // Spring wraps the scheduled method, and the wrapper names it as "<class>.<method>".
                .filter(task -> task.toString().equals(AuditCheckpointPublisher.class.getName() + ".publish"))
                .map(IntervalTask.class::cast)
                .toList();

        assertThat(checkpointTasks).singleElement().satisfies(task -> {
            assertThat(task.getIntervalDuration()).isEqualTo(Duration.ofHours(2));
            assertThat(task.getInitialDelayDuration()).isEqualTo(Duration.ofHours(2));
        });
    }

    @Test
    @Order(2)
    void aCheckpointFromTheLogIsTheHeadAndAnUntouchedChainVerifiesAgainstIt(CapturedOutput output) throws Exception {
        String admin = TestClients.adminKey(port);
        TestClients.register(port, "client", "checkpoint/*");

        Checkpoint checkpoint = publishCheckpoint(output);

        assertThat(checkpoint.seq()).isEqualTo(headSequence());
        assertThat(checkpoint.head()).isEqualTo(new AuditMac(headMac()).toHex());
        assertThat(verify(admin, checkpoint)).isEqualTo(Map.of("intact", true, "checked", checkpoint.seq()));
    }

    @Test
    @Order(3)
    void anEntryEditedInTheDatabaseIsDetected(CapturedOutput output) throws Exception {
        String admin = TestClients.adminKey(port);
        TestClients.register(port, "client", "edited/*");
        Checkpoint checkpoint = publishCheckpoint(output);
        long edited = checkpoint.seq() - 1;

        Map<String, Object> result = whileTampered(() -> {
            jdbc.sql("update audit_entry set outcome = 'DENIED' where sequence = :sequence")
                    .param("sequence", edited).update();
            return verify(admin, checkpoint);
        });

        assertThat(result).isEqualTo(Map.of("intact", false, "checked", edited - 1, "brokenAt", edited));
        assertThat(verify(admin, checkpoint)).containsEntry("intact", true);
    }

    @Test
    @Order(4)
    void anEntryRemovedWithTheRestOfTheChainRebuiltWithoutTheKeyIsDetected(CapturedOutput output) throws Exception {
        String admin = TestClients.adminKey(port);
        TestClients.register(port, "client", "removed/*");
        TestClients.register(port, "client", "removed/*");
        Checkpoint checkpoint = publishCheckpoint(output);
        long removed = checkpoint.seq() - 2;

        Map<String, Object> result = whileTampered(() -> {
            jdbc.sql("delete from audit_entry where sequence = :sequence").param("sequence", removed).update();
            Checkpoint rebuilt = rebuildWithAKeyOfTheirOwn(removed);
            // The rebuilt chain fails even against the head the insider made up, not only against the log.
            assertThat(verify(admin, rebuilt)).containsEntry("brokenAt", removed);
            return verify(admin, checkpoint);
        });

        assertThat(result).isEqualTo(Map.of("intact", false, "checked", removed - 1, "brokenAt", removed));
        assertThat(verify(admin, checkpoint)).containsEntry("intact", true);
    }

    @Test
    @Order(5)
    void cuttingOffTheLastEntriesIsDetectedAgainstAnEarlierCheckpoint(CapturedOutput output) throws Exception {
        String admin = TestClients.adminKey(port);
        TestClients.register(port, "client", "cut/*");
        TestClients.register(port, "client", "cut/*");
        Checkpoint checkpoint = publishCheckpoint(output);
        long kept = checkpoint.seq() - 2;

        Map<String, Object> result = whileTampered(() -> {
            byte[] keptMac = jdbc.sql("select mac from audit_entry where sequence = :sequence")
                    .param("sequence", kept).query(byte[].class).single();
            jdbc.sql("delete from audit_entry where sequence > :sequence").param("sequence", kept).update();
            jdbc.sql("update audit_head set sequence = :sequence, mac = :mac")
                    .param("sequence", kept).param("mac", keptMac).update();
            // What is left is a valid chain: only the checkpoint shows that it used to be longer.
            assertThat(verify(admin, new Checkpoint(kept, new AuditMac(keptMac).toHex())))
                    .containsEntry("intact", true);
            return verify(admin, checkpoint);
        });

        assertThat(result).isEqualTo(Map.of("intact", false, "checked", kept, "brokenAt", kept + 1));
        assertThat(verify(admin, checkpoint)).containsEntry("intact", true);
    }

    @Test
    @Order(6)
    void anEntryEditedIntoSomethingTheVaultNeverWritesIsABreakNotAnError(CapturedOutput output) throws Exception {
        String admin = TestClients.adminKey(port);
        TestClients.register(port, "client", "unreadable/*");
        Checkpoint checkpoint = publishCheckpoint(output);
        long edited = checkpoint.seq() - 1;

        Map<String, Object> result = whileTampered(() -> {
            jdbc.sql("update audit_entry set path = '../escape' where sequence = :sequence")
                    .param("sequence", edited).update();
            return verify(admin, checkpoint);
        });

        assertThat(result).isEqualTo(Map.of("intact", false, "checked", edited - 1, "brokenAt", edited));
    }

    @Test
    @Order(7)
    void onlyAdminsVerifyTheChain(CapturedOutput output) throws Exception {
        String client = TestClients.register(port, "client", "verify/*").apiKey();
        String body = body(publishCheckpoint(output));

        assertThat(post(client, body).statusCode()).isEqualTo(403);
        assertThat(post(null, body).statusCode()).isEqualTo(401);
    }

    @Test
    @Order(8)
    void malformedCheckpointsAreRejected() throws Exception {
        String admin = TestClients.adminKey(port);
        String initial = AuditMac.INITIAL.toHex();

        for (String body : List.of("{}", "{\"seq\": 1}", "{\"head\": \"" + initial + "\"}",
                "{\"seq\": -1, \"head\": \"" + initial + "\"}", "{\"seq\": 1, \"head\": \"not-hex\"}",
                "{\"seq\": 1, \"head\": \"\"}", "{\"seq\": \"one\", \"head\": \"" + initial + "\"}",
                "{\"seq\": 0, \"head\": \"01\"}", "not json")) {
            assertThat(post(admin, body).statusCode()).as(body).isEqualTo(400);
        }
    }

    @Test
    @Order(9)
    void shuttingDownPublishesTheLastHead(CapturedOutput output) {
        // A second vault on the same database: the context of this class belongs to the test framework, which
        // cannot have it closed under its feet.
        ConfigurableApplicationContext vault = startAnotherVault();
        String expected;
        try {
            vault.getBean(TransactionTemplate.class).executeWithoutResult(status -> vault.getBean(AuditTrail.class)
                    .record(AuditEvent.of(ClientId.newId(), AuditOperation.LIST, null, null, AuditOutcome.ALLOWED)));
            expected = "audit checkpoint seq=" + headSequence() + " head=" + new AuditMac(headMac()).toHex();
            assertThat(output.getOut()).doesNotContain(expected);
        } finally {
            vault.close();
        }

        assertThat(output.getOut()).contains(expected);
    }

    private ConfigurableApplicationContext startAnotherVault() {
        HikariDataSource database = (HikariDataSource) dataSource;
        Map<String, Object> properties = new HashMap<>();
        properties.put("server.port", "0");
        properties.put("VAULT_DB_URL", database.getJdbcUrl());
        properties.put("VAULT_DB_USER", database.getUsername());
        properties.put("VAULT_DB_PASSWORD", database.getPassword());
        for (String path : List.of("VAULT_MASTER_KEYSET_PATH", "VAULT_AUDIT_KEYSET_PATH", "VAULT_BOOTSTRAP_TOKEN_PATH")) {
            properties.put(path, environment.getRequiredProperty(path));
        }
        return new SpringApplicationBuilder(EnvelopeVaultApplication.class).properties(properties).run();
    }

    /** Makes the vault publish a checkpoint now and reads it back from the log, as an auditor would. */
    private Checkpoint publishCheckpoint(CapturedOutput output) {
        publisher.publish();
        Matcher matcher = CHECKPOINT.matcher(output.getOut());
        Checkpoint last = null;
        while (matcher.find()) {
            last = new Checkpoint(Long.parseLong(matcher.group(1)), matcher.group(2));
        }
        assertThat(last).as("a checkpoint line in the log").isNotNull();
        return last;
    }

    private interface Tampering {
        Map<String, Object> run() throws Exception;
    }

    /** Runs the tampering on the database and then puts the chain and its head back exactly as they were. */
    private Map<String, Object> whileTampered(Tampering tampering) throws Exception {
        jdbc.sql("create table audit_entry_saved as select * from audit_entry").update();
        jdbc.sql("create table audit_head_saved as select * from audit_head").update();
        try {
            return tampering.run();
        } finally {
            jdbc.sql("delete from audit_entry").update();
            jdbc.sql("insert into audit_entry select * from audit_entry_saved").update();
            jdbc.sql("update audit_head set sequence = saved.sequence, mac = saved.mac from audit_head_saved saved")
                    .update();
            jdbc.sql("drop table audit_entry_saved").update();
            jdbc.sql("drop table audit_head_saved").update();
        }
    }

    /**
     * What an insider without the audit key can do after removing an entry: renumber the entries after it and
     * link each to the one before with a MAC of a key of their own, then move the head. Returns that head.
     */
    private Checkpoint rebuildWithAKeyOfTheirOwn(long removed) throws Exception {
        MacConfig.register();
        Mac theirs = TinkJsonProtoKeysetFormat.parseKeyset(TestKeysets.newAuditKeysetJson(),
                        RegistryConfiguration.get(), InsecureSecretKeyAccess.get())
                .getPrimitive(RegistryConfiguration.get(), Mac.class);
        byte[] previous = jdbc.sql("select mac from audit_entry where sequence = :sequence")
                .param("sequence", removed - 1).query(byte[].class).single();
        long sequence = removed;
        for (AuditEntry entry : new JdbcAuditChainRepository(jdbc).findOldestFirst(removed, 1000)) {
            byte[] mac = theirs.computeMac(
                    AuditEntry.macInput(sequence, entry.occurredAt(), entry.event(), new AuditMac(previous)));
            jdbc.sql("""
                    update audit_entry set sequence = :sequence, previous_mac = :previous, mac = :mac
                    where sequence = :old""")
                    .param("sequence", sequence).param("previous", previous).param("mac", mac)
                    .param("old", entry.sequence()).update();
            previous = mac;
            sequence++;
        }
        jdbc.sql("update audit_head set sequence = :sequence, mac = :mac")
                .param("sequence", sequence - 1).param("mac", previous).update();
        return new Checkpoint(sequence - 1, new AuditMac(previous).toHex());
    }

    private long headSequence() {
        return jdbc.sql("select sequence from audit_head").query(Long.class).single();
    }

    private byte[] headMac() {
        return jdbc.sql("select mac from audit_head").query(byte[].class).single();
    }

    private Map<String, Object> verify(String key, Checkpoint checkpoint) throws Exception {
        HttpResponse<String> response = post(key, body(checkpoint));
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        Map<String, Object> result = new HashMap<>(JsonParserFactory.getJsonParser().parseMap(response.body()));
        // JSON numbers come back as the smallest type that fits; compare them as longs, and drop the null.
        result.replaceAll((name, value) -> value instanceof Number number ? number.longValue() : value);
        result.values().removeIf(Objects::isNull);
        return result;
    }

    private static String body(Checkpoint checkpoint) {
        return "{\"seq\": " + checkpoint.seq() + ", \"head\": \"" + checkpoint.head() + "\"}";
    }

    private HttpResponse<String> post(String key, String json) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/v1/audit/verify"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json));
        if (key != null) {
            request.header("Authorization", "Bearer " + key);
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }
}
