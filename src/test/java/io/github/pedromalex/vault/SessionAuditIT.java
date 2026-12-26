package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import io.github.pedromalex.vault.domain.AuditMac;
import io.github.pedromalex.vault.support.IntegrationTest;
import io.github.pedromalex.vault.support.TestClients;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.json.JsonParserFactory;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * ADR-0005, decision 6, and T6: logging in to the console, logging out and a refused login enter the audit chain,
 * with the client when it is known, and the chain stays intact. A login or logout whose entry cannot be written
 * does not happen (ADR-0004).
 */
@IntegrationTest
class SessionAuditIT {

    private static final String UNKNOWN_CLIENT = "00000000-0000-0000-0000-000000000000";
    private static final String WRONG_KEY = "evk_" + "A".repeat(43);

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcClient jdbc;

    @Test
    void loginLogoutAndRefusedLoginsAreAuditedAndTheChainStaysIntact() throws Exception {
        String admin = TestClients.adminKey(port);
        TestClients.Issued console = TestClients.register(port, "admin");
        TestClients.Issued machine = TestClients.register(port, "client");
        long before = headSequence();

        Login session = login(console.apiKey(), null);
        assertThat(login(null, session.cookie())).isNull();
        assertThat(logout(session).statusCode()).isEqualTo(204);
        assertThat(login(machine.apiKey(), null)).isNull();
        assertThat(login(WRONG_KEY, null)).isNull();

        // Newest first.
        assertThat(sessionEntries("client=" + console.id(), admin))
                .extracting(entry -> entry.get("operation"), entry -> entry.get("outcome"))
                .containsExactly(
                        tuple("CLOSE_SESSION", "ALLOWED"),
                        tuple("OPEN_SESSION", "DENIED"),
                        tuple("OPEN_SESSION", "ALLOWED"));
        assertThat(sessionEntries("client=" + machine.id(), admin))
                .extracting(entry -> entry.get("operation"), entry -> entry.get("outcome"))
                .containsExactly(tuple("OPEN_SESSION", "DENIED"));
        List<Map<String, Object>> unknown = entries("client=" + UNKNOWN_CLIENT + "&limit=500", admin);
        assertThat(unknown).anySatisfy(entry -> {
            assertThat(((Number) entry.get("sequence")).longValue()).isGreaterThan(before);
            assertThat(entry).containsEntry("operation", "OPEN_SESSION").containsEntry("outcome", "DENIED")
                    .containsEntry("client", null);
        });
        assertThat(verifyAgainstTheHead(admin)).containsEntry("intact", true);
    }

    @Test
    void aSessionThatIsOnlyReadLeavesNoEntry() throws Exception {
        TestClients.Issued console = TestClients.register(port, "admin");
        Login session = login(console.apiKey(), null);

        assertThat(send("GET", "/v1/session", null, session.cookie()).statusCode()).isEqualTo(200);

        assertThat(sessionEntries("client=" + console.id(), TestClients.adminKey(port)))
                .extracting(entry -> entry.get("operation")).containsExactly("OPEN_SESSION");
    }

    @Test
    void whenTheEntryCannotBeWrittenNoSessionOpensOrCloses() throws Exception {
        String key = TestClients.register(port, "admin").apiKey();
        Login open = login(key, null);
        long headBefore = headSequence();

        HttpResponse<String> login;
        HttpResponse<String> logout;
        HttpResponse<String> refused;
        breakAuditWrites();
        try {
            login = send("POST", "/v1/session", key, null);
            logout = logout(open);
            refused = send("POST", "/v1/session", WRONG_KEY, null);
        } finally {
            repairAuditWrites();
        }

        assertThat(login.statusCode()).isEqualTo(500);
        assertThat(login.headers().firstValue("Set-Cookie")).isEmpty();
        assertThat(logout.statusCode()).isEqualTo(500);
        // The refusal cannot be recorded, so it is a failure, never a 401 that leaves no trace.
        assertThat(refused.statusCode()).isEqualTo(500);
        assertThat(headSequence()).isEqualTo(headBefore);
        assertThat(send("GET", "/v1/session", null, open.cookie()).statusCode()).isEqualTo(200);
    }

    private record Login(String cookie, String csrfToken) {
    }

    /** @return the session cookie and its CSRF token, or null when the login was refused with the usual 401 */
    private Login login(String key, String cookie) throws Exception {
        HttpResponse<String> response = send("POST", "/v1/session", key, cookie);
        if (response.statusCode() == 401) {
            assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
            return null;
        }
        assertThat(response.statusCode()).isEqualTo(200);
        String setCookie = response.headers().firstValue("Set-Cookie").orElseThrow();
        return new Login(setCookie.substring("__Host-evs=".length(), setCookie.indexOf(';')),
                (String) parse(response.body()).get("csrfToken"));
    }

    /** As the console does it: with the session's CSRF token and the vault's own Origin (ADR-0005, decision 4). */
    private HttpResponse<String> logout(Login session) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/v1/session"))
                .header("Cookie", "__Host-evs=" + session.cookie())
                .header("X-CSRF-Token", session.csrfToken())
                .header("Origin", "http://localhost:" + port)
                .DELETE()
                .build();
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }

    /** The session entries only: the search by client also finds the admin operations done on that client. */
    private List<Map<String, Object>> sessionEntries(String query, String admin) throws Exception {
        return entries(query, admin).stream()
                .filter(entry -> ((String) entry.get("operation")).endsWith("_SESSION"))
                .toList();
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> entries(String query, String admin) throws Exception {
        HttpResponse<String> response = send("GET", "/v1/admin/audit?" + query, admin, null);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        return (List<Map<String, Object>>) parse(response.body()).get("entries");
    }

    private Map<String, Object> verifyAgainstTheHead(String admin) throws Exception {
        long sequence = headSequence();
        String head = new AuditMac(jdbc.sql("select mac from audit_entry where sequence = ?").param(sequence)
                .query(byte[].class).single()).toHex();
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/v1/audit/verify"))
                .header("Authorization", "Bearer " + admin)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"seq\": " + sequence + ", \"head\": \"" + head + "\"}"))
                .build();
        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        return parse(response.body());
    }

    private HttpResponse<String> send(String method, String path, String key, String cookie) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .method(method, HttpRequest.BodyPublishers.noBody());
        if (key != null) {
            request.header("Authorization", "Bearer " + key);
        }
        if (cookie != null) {
            request.header("Cookie", "__Host-evs=" + cookie);
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** A trigger makes every insert into the trail fail, as a full disk or a broken table would. */
    private void breakAuditWrites() {
        jdbc.sql("""
                create function session_audit_test_refuse() returns trigger language plpgsql as $$
                begin
                    raise exception 'audit writes are broken for this test';
                end
                $$""").update();
        jdbc.sql("create trigger session_audit_test_refuse before insert on audit_entry "
                + "for each row execute function session_audit_test_refuse()").update();
    }

    private void repairAuditWrites() {
        jdbc.sql("drop trigger if exists session_audit_test_refuse on audit_entry").update();
        jdbc.sql("drop function if exists session_audit_test_refuse()").update();
    }

    private long headSequence() {
        return jdbc.sql("select sequence from audit_head").query(Long.class).single();
    }

    private static Map<String, Object> parse(String json) {
        return JsonParserFactory.getJsonParser().parseMap(json);
    }
}
