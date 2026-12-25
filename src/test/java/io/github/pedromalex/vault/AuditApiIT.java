package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import io.github.pedromalex.vault.support.IntegrationTest;
import io.github.pedromalex.vault.support.TestBootstrap;
import io.github.pedromalex.vault.support.TestClients;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.boot.json.JsonParserFactory;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * T6: admin operations enter the audit chain, and an admin searches the trail by client, path and period, a
 * page at a time. Every test works on clients and paths of its own, because the trail is shared by all ITs.
 */
@IntegrationTest
class AuditApiIT {

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;

    @Test
    void adminOperationsAreRecordedWithTheClientTheyActedOn() throws Exception {
        String admin = TestClients.adminKey(port);
        TestClients.Issued billing = TestClients.register(port, "client", "billing/*");
        String missing = UUID.randomUUID().toString();
        assertThat(send("DELETE", "/v1/admin/clients/" + billing.id() + "/policies/billing/*", admin).statusCode())
                .isEqualTo(204);
        assertThat(send("DELETE", "/v1/admin/clients/" + billing.id() + "/key", admin).statusCode()).isEqualTo(204);
        assertThat(send("DELETE", "/v1/admin/clients/" + missing + "/key", admin).statusCode()).isEqualTo(404);

        List<Map<String, Object>> entries = entries(search("client=" + billing.id(), admin));
        List<Map<String, Object>> refused = entries(search("client=" + missing, admin));

        assertThat(entries).extracting(e -> e.get("operation"), e -> e.get("policy"), e -> e.get("outcome"))
                .containsExactly(
                        tuple("REVOKE_KEY", null, "ALLOWED"),
                        tuple("REMOVE_POLICY", "billing/*", "ALLOWED"),
                        tuple("GRANT_POLICY", "billing/*", "ALLOWED"),
                        tuple("REGISTER_CLIENT", null, "ALLOWED"));
        assertThat(entries).allSatisfy(entry -> {
            assertThat(entry.get("subject")).isEqualTo(billing.id());
            assertThat(entry.get("client")).isNotEqualTo(billing.id());
        });
        assertThat(refused).extracting(e -> e.get("operation"), e -> e.get("outcome"))
                .containsExactly(tuple("REVOKE_KEY", "NOT_FOUND"));
    }

    @Test
    void filtersByPathMatchSecretPathsAndPolicyPrefixesSegmentBySegment() throws Exception {
        String admin = TestClients.adminKey(port);
        String root = "aud_" + UUID.randomUUID().toString().substring(0, 8);
        TestClients.Issued writer = TestClients.register(port, "client", root + "/*");
        TestClients.Issued other = TestClients.register(port, "client", root + "x/*");
        assertThat(put("/v1/secrets/" + root + "/a", writer.apiKey()).statusCode()).isEqualTo(201);
        assertThat(send("GET", "/v1/secrets/" + root + "/a", writer.apiKey()).statusCode()).isEqualTo(200);
        assertThat(put("/v1/secrets/" + root + "x/b", other.apiKey()).statusCode()).isEqualTo(201);
        TestClients.grant(port, writer.id(), root + "/deeper/*");

        List<Map<String, Object>> underRoot = entries(search("path=" + root, admin));
        List<Map<String, Object>> exact = entries(search("path=" + root + "/a", admin));
        List<Map<String, Object>> shorter = entries(search("path=" + root.substring(0, root.length() - 1), admin));

        assertThat(underRoot).extracting(e -> e.get("operation"), e -> e.get("path"), e -> e.get("policy"))
                .containsExactly(
                        tuple("GRANT_POLICY", null, root + "/deeper/*"),
                        tuple("READ", root + "/a", null),
                        tuple("WRITE", root + "/a", null),
                        tuple("GRANT_POLICY", null, root + "/*"));
        assertThat(exact).extracting(e -> e.get("operation")).containsExactly("READ", "WRITE");
        assertThat(shorter).isEmpty();
    }

    @Test
    void filtersByPeriodWithAnInclusiveStartAndAnExclusiveEnd() throws Exception {
        String admin = TestClients.adminKey(port);
        Instant before = Instant.now().minusSeconds(1);
        TestClients.Issued client = TestClients.register(port, "client", "period/*");
        Instant after = Instant.now().plusSeconds(1);
        String byClient = "client=" + client.id();

        assertThat(entries(search(byClient + "&from=" + before + "&to=" + after, admin))).hasSize(2);
        assertThat(entries(search(byClient + "&to=" + before, admin))).isEmpty();
        assertThat(entries(search(byClient + "&from=" + after, admin))).isEmpty();
    }

    @Test
    void thePeriodBoundsAreExactToTheMicrosecond() throws Exception {
        String admin = TestClients.adminKey(port);
        TestClients.Issued client = TestClients.register(port, "client");
        String byClient = "client=" + client.id();
        String at = (String) entries(search(byClient, admin)).getFirst().get("occurredAt");

        assertThat(entries(search(byClient + "&from=" + at, admin))).hasSize(1);
        assertThat(entries(search(byClient + "&to=" + at, admin))).isEmpty();
    }

    @Test
    void refusedAdminOperationsAreRecordedAsNotFound() throws Exception {
        String admin = TestClients.adminKey(port);
        TestClients.Issued billing = TestClients.register(port, "client");
        String missing = UUID.randomUUID().toString();

        assertThat(send("PUT", "/v1/admin/clients/" + missing + "/policies/refused/*", admin).statusCode())
                .isEqualTo(404);
        assertThat(send("DELETE", "/v1/admin/clients/" + billing.id() + "/policies/refused/*", admin).statusCode())
                .isEqualTo(404);

        assertThat(entries(search("client=" + missing, admin)))
                .extracting(e -> e.get("operation"), e -> e.get("policy"), e -> e.get("outcome"))
                .containsExactly(tuple("GRANT_POLICY", "refused/*", "NOT_FOUND"));
        assertThat(entries(search("client=" + billing.id(), admin)))
                .extracting(e -> e.get("operation"), e -> e.get("outcome"))
                .containsExactly(tuple("REMOVE_POLICY", "NOT_FOUND"), tuple("REGISTER_CLIENT", "ALLOWED"));
    }

    @Test
    void theFirstAdminIsRecordedAsRegisteringItself() throws Exception {
        String admin = TestClients.adminKey(port);
        String firstAdminId = (String) parse(TestBootstrap.firstBootstrap(port).body()).get("id");

        // The first admin acts in every IT, so its registration sits pages back: walk them all.
        assertThat(allEntries("client=" + firstAdminId + "&limit=500", admin))
                .filteredOn(entry -> firstAdminId.equals(entry.get("subject")))
                .extracting(e -> e.get("client"), e -> e.get("operation"), e -> e.get("outcome"))
                .containsExactly(tuple(firstAdminId, "REGISTER_CLIENT", "ALLOWED"));
    }

    @Test
    void pagesWalkTheTrailNewestFirstWithoutGapsOrRepeats() throws Exception {
        String admin = TestClients.adminKey(port);
        TestClients.Issued client = TestClients.register(port, "client", "pages/*");
        for (int i = 0; i < 3; i++) {
            send("GET", "/v1/secrets", client.apiKey());
        }

        List<Long> sequences = new ArrayList<>();
        String query = "client=" + client.id() + "&limit=2";
        Map<String, Object> page = search(query, admin);
        int pages = 1;
        while (page.get("nextBefore") != null) {
            entries(page).forEach(entry -> sequences.add(((Number) entry.get("sequence")).longValue()));
            page = search(query + "&before=" + page.get("nextBefore"), admin);
            pages++;
        }
        entries(page).forEach(entry -> sequences.add(((Number) entry.get("sequence")).longValue()));

        assertThat(pages).isEqualTo(3);
        assertThat(sequences).hasSize(5).doesNotHaveDuplicates().isSortedAccordingTo((a, b) -> Long.compare(b, a));
    }

    @Test
    void theTrailNeverShowsSecretValuesNorApiKeys() throws Exception {
        String admin = TestClients.adminKey(port);
        TestClients.Issued client = TestClients.register(port, "client", "leak/*");
        String value = "value-that-must-not-show-" + UUID.randomUUID();
        assertThat(send("PUT", "/v1/secrets/leak/a", client.apiKey(), "{\"value\": \"" + value + "\"}").statusCode())
                .isEqualTo(201);
        send("GET", "/v1/secrets/leak/a", client.apiKey());

        HttpResponse<String> response = send("GET", "/v1/admin/audit?client=" + client.id(), admin);

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).doesNotContain(value).doesNotContain(client.apiKey()).doesNotContain("evk_");
        assertThat(entries(parse(response.body()))).allSatisfy(entry -> assertThat(entry.keySet())
                .containsExactlyInAnyOrder("sequence", "occurredAt", "client", "operation", "path", "version",
                        "subject", "policy", "outcome"));
    }

    @Test
    void onlyAdminsReadTheTrail() throws Exception {
        String client = TestClients.register(port, "client", "only/*").apiKey();

        assertThat(send("GET", "/v1/admin/audit", client).statusCode()).isEqualTo(403);
        assertThat(send("GET", "/v1/admin/audit", null).statusCode()).isEqualTo(401);
    }

    @Test
    void malformedFiltersAreRejected() throws Exception {
        String admin = TestClients.adminKey(port);

        for (String query : List.of("client=not-a-uuid", "from=yesterday", "to=2027-01-11", "limit=0", "limit=501",
                "limit=ten", "before=0", "path=" + URLEncoder.encode("../x", StandardCharsets.UTF_8))) {
            assertThat(send("GET", "/v1/admin/audit?" + query, admin).statusCode()).as(query).isEqualTo(400);
        }
    }

    private Map<String, Object> search(String query, String key) throws Exception {
        HttpResponse<String> response = send("GET", "/v1/admin/audit?" + query, key);
        assertThat(response.statusCode()).as(query).isEqualTo(200);
        return parse(response.body());
    }

    private List<Map<String, Object>> allEntries(String query, String key) throws Exception {
        List<Map<String, Object>> all = new ArrayList<>();
        Map<String, Object> page = search(query, key);
        all.addAll(entries(page));
        while (page.get("nextBefore") != null) {
            page = search(query + "&before=" + page.get("nextBefore"), key);
            all.addAll(entries(page));
        }
        return all;
    }

    private static Map<String, Object> parse(String json) {
        return JsonParserFactory.getJsonParser().parseMap(json);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> entries(Map<String, Object> page) {
        return (List<Map<String, Object>>) page.get("entries");
    }

    private HttpResponse<String> put(String path, String key) throws Exception {
        return send("PUT", path, key, "{\"value\": \"v\"}");
    }

    private HttpResponse<String> send(String method, String path, String key) throws Exception {
        return send(method, path, key, null);
    }

    private HttpResponse<String> send(String method, String path, String key, String json) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path));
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
