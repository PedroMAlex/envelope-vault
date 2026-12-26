package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.pedromalex.vault.support.IntegrationTest;
import io.github.pedromalex.vault.support.TestClients;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.boot.json.JsonParserFactory;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * ADR-0005, T10 and T12: the console trades an admin API key, once, for a session in an HttpOnly cookie. The key
 * never comes back, the session reaches only the admin routes, and revoking the key or logging out ends it.
 */
@IntegrationTest
class SessionApiIT {

    private static final String UNAUTHORIZED_BODY =
            "{\"error\":\"unauthorized\",\"message\":\"a valid API key is required\"}";

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;

    @Test
    void anAdminKeyBecomesASessionCookieThatScriptsCannotRead() throws Exception {
        TestClients.Issued admin = TestClients.register(port, "admin");

        HttpResponse<String> login = send("POST", "/v1/session", admin.apiKey(), null);

        assertThat(login.statusCode()).isEqualTo(200);
        String setCookie = login.headers().firstValue("Set-Cookie").orElseThrow();
        assertThat(setCookie).startsWith("__Host-evs=").contains("Path=/").contains("Secure").contains("HttpOnly")
                .contains("SameSite=Strict").doesNotContain("Domain=");
        String cookie = cookieValue(setCookie);
        assertThat(cookie).matches("[A-Za-z0-9_-]{43}").isNotEqualTo(admin.apiKey());
        assertThat(login.body()).doesNotContain(admin.apiKey()).doesNotContain(cookie);
        Map<String, Object> body = parse(login.body());
        assertThat(clientOf(body)).containsEntry("id", admin.id());
        assertThat(Instant.parse((String) body.get("expiresAt"))).isAfter(Instant.now());
    }

    @Test
    void theSessionTellsWhoIsLoggedInAndReachesTheAdminRoutes() throws Exception {
        TestClients.Issued admin = TestClients.register(port, "admin");
        String cookie = login(admin.apiKey());

        HttpResponse<String> current = withCookie("GET", "/v1/session", cookie);
        HttpResponse<String> clients = withCookie("GET", "/v1/admin/clients", cookie);

        assertThat(current.statusCode()).isEqualTo(200);
        assertThat(clientOf(parse(current.body()))).containsEntry("id", admin.id());
        assertThat(clients.statusCode()).isEqualTo(200);
    }

    /** T11: the SPA keeps the token only in memory, so after a reload it reads the same one back from the session. */
    @Test
    void theSessionGivesBackTheCsrfTokenTheLoginGave() throws Exception {
        Login login = loginWithCsrf(TestClients.register(port, "admin").apiKey());

        HttpResponse<String> current = withCookie("GET", "/v1/session", login.cookie());

        assertThat(login.csrfToken()).matches("[A-Za-z0-9_-]{43}").isNotEqualTo(login.cookie());
        assertThat(parse(current.body())).containsEntry("csrfToken", login.csrfToken());
    }

    /**
     * Behind the TLS proxy the browser's Origin is the public one: the vault takes its own origin from the forwarded
     * scheme and host (server.forward-headers-strategy), and the direct, internal one no longer matches.
     */
    @Test
    void behindTheTlsProxyTheVaultsOriginIsThePublicOne() throws Exception {
        Login login = loginWithCsrf(TestClients.register(port, "admin").apiKey());
        String allowed = newClientName();
        String refused = newClientName();

        HttpResponse<String> fromPublic = send(asSession("POST", "/v1/admin/clients", login.cookie(),
                login.csrfToken(), "https://vault.example", registerBody(allowed))
                .header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", "vault.example"));
        HttpResponse<String> fromInternal = send(asSession("POST", "/v1/admin/clients", login.cookie(),
                login.csrfToken(), origin(), registerBody(refused))
                .header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", "vault.example"));

        assertThat(fromPublic.statusCode()).isEqualTo(201);
        assertThat(fromInternal.statusCode()).isEqualTo(403);
        assertThat(adminListsClients()).contains(allowed).doesNotContain(refused);
    }

    @Test
    void withoutASessionTheCurrentSessionIs401EvenWithAnApiKey() throws Exception {
        assertThat(send("GET", "/v1/session", null, null).statusCode()).isEqualTo(401);
        assertThat(send("GET", "/v1/session", TestClients.adminKey(port), null).statusCode()).isEqualTo(401);
        assertThat(withCookie("GET", "/v1/session", "A".repeat(43)).statusCode()).isEqualTo(401);
    }

    @Test
    void onlyAValidAdminKeyLogsInAndEveryRefusalIsTheSame401() throws Exception {
        TestClients.Issued revoked = TestClients.register(port, "admin");
        send("DELETE", "/v1/admin/clients/" + revoked.id() + "/key", TestClients.adminKey(port), null);
        String clientScope = TestClients.register(port, "client", "only/*").apiKey();

        for (String key : java.util.Arrays.asList(null, "not-a-key", revoked.apiKey(), clientScope)) {
            HttpResponse<String> refused = send("POST", "/v1/session", key, null);
            assertThat(refused.statusCode()).as("key %s", key == null ? "none" : "given").isEqualTo(401);
            assertThat(refused.body()).isEqualTo(UNAUTHORIZED_BODY);
            assertThat(refused.headers().firstValue("Set-Cookie")).isEmpty();
        }
    }

    @Test
    void aSessionCannotOpenAnotherSession() throws Exception {
        String cookie = login(TestClients.register(port, "admin").apiKey());

        HttpResponse<String> renewal = withCookie("POST", "/v1/session", cookie);

        assertThat(renewal.statusCode()).isEqualTo(401);
        assertThat(renewal.headers().firstValue("Set-Cookie")).isEmpty();
    }

    /** A session never stands in for a client key: the secret routes answer as if nothing was presented. */
    @Test
    void aSessionReachesNoSecretRoute() throws Exception {
        String cookie = login(TestClients.register(port, "admin").apiKey());

        for (String route : List.of("/v1/secrets", "/v1/secrets/session/anything")) {
            HttpResponse<String> response = withCookie("GET", route, cookie);
            assertThat(response.statusCode()).as(route).isEqualTo(401);
            assertThat(response.body()).as(route).isEqualTo(UNAUTHORIZED_BODY);
        }
        assertThat(withCookie("PUT", "/v1/secrets/session/anything", cookie).statusCode()).isEqualTo(401);
    }

    @Test
    void revokingTheKeyEndsItsSessionsOnTheNextRequest() throws Exception {
        TestClients.Issued admin = TestClients.register(port, "admin");
        String cookie = login(admin.apiKey());
        assertThat(withCookie("GET", "/v1/session", cookie).statusCode()).isEqualTo(200);

        send("DELETE", "/v1/admin/clients/" + admin.id() + "/key", TestClients.adminKey(port), null);

        assertThat(withCookie("GET", "/v1/session", cookie).statusCode()).isEqualTo(401);
        assertThat(withCookie("GET", "/v1/admin/clients", cookie).statusCode()).isEqualTo(401);
    }

    @Test
    void loggingOutEndsTheSessionOnTheServer() throws Exception {
        Login login = loginWithCsrf(TestClients.register(port, "admin").apiKey());
        String cookie = login.cookie();

        HttpResponse<String> logout = send(asSession("DELETE", "/v1/session", cookie, login.csrfToken(), origin(), null));

        assertThat(logout.statusCode()).isEqualTo(204);
        assertThat(logout.headers().firstValue("Set-Cookie")).hasValueSatisfying(cleared ->
                assertThat(cleared).startsWith("__Host-evs=").contains("Max-Age=0"));
        assertThat(withCookie("GET", "/v1/session", cookie).statusCode()).isEqualTo(401);
        assertThat(withCookie("GET", "/v1/admin/clients", cookie).statusCode()).isEqualTo(401);
    }

    @Test
    void loggingInAgainReplacesTheSessionTheBrowserStillHeld() throws Exception {
        String key = TestClients.register(port, "admin").apiKey();
        String old = login(key);

        HttpResponse<String> again = http.send(request("POST", "/v1/session")
                .header("Authorization", "Bearer " + key).header("Cookie", "__Host-evs=" + old)
                .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());

        String fresh = cookieValue(again.headers().firstValue("Set-Cookie").orElseThrow());
        assertThat(fresh).isNotEqualTo(old);
        assertThat(withCookie("GET", "/v1/session", old).statusCode()).isEqualTo(401);
        assertThat(withCookie("GET", "/v1/session", fresh).statusCode()).isEqualTo(200);
    }

    /** T11: with its CSRF token and from the vault's own origin, the console changes state through the cookie. */
    @Test
    void aSessionChangesStateWithItsCsrfTokenFromTheVaultsOrigin() throws Exception {
        Login login = loginWithCsrf(TestClients.register(port, "admin").apiKey());
        String name = newClientName();

        HttpResponse<String> register = changeState(login.cookie(), login.csrfToken(), origin(), registerBody(name));

        assertThat(register.statusCode()).isEqualTo(201);
        assertThat(adminListsClients()).contains(name);
    }

    /**
     * T11: a forged request carries the cookie but not the token, or comes from another origin. It is 403 and changes
     * nothing; a token from another session does not count either.
     */
    @Test
    void aStateChangeThroughTheCookieWithoutTheRightTokenAndOriginIs403AndChangesNothing() throws Exception {
        Login login = loginWithCsrf(TestClients.register(port, "admin").apiKey());
        Login other = loginWithCsrf(TestClients.register(port, "admin").apiKey());
        record Attempt(String label, String csrfToken, String origin) {
        }
        List<Attempt> attempts = List.of(
                new Attempt("no token", null, origin()),
                new Attempt("empty token", "", origin()),
                new Attempt("wrong token", "A".repeat(43), origin()),
                new Attempt("another session's token", other.csrfToken(), origin()),
                new Attempt("no Origin", login.csrfToken(), null),
                new Attempt("another Origin", login.csrfToken(), "https://attacker.example"),
                new Attempt("another port", login.csrfToken(), "http://localhost:" + (port + 1)),
                new Attempt("another scheme", login.csrfToken(), "https://localhost:" + port),
                new Attempt("opaque Origin", login.csrfToken(), "null"));

        for (Attempt attempt : attempts) {
            String name = newClientName();
            HttpResponse<String> refused = changeState(login.cookie(), attempt.csrfToken(), attempt.origin(),
                    registerBody(name));
            assertThat(refused.statusCode()).as(attempt.label()).isEqualTo(403);
            assertThat(parse(refused.body())).as(attempt.label()).containsEntry("error", "csrf_refused");
            assertThat(adminListsClients()).as(attempt.label()).doesNotContain(name);
        }
    }

    @Test
    void loggingOutThroughTheCookieAlsoNeedsTheCsrfToken() throws Exception {
        Login login = loginWithCsrf(TestClients.register(port, "admin").apiKey());

        HttpResponse<String> forged = withCookie("DELETE", "/v1/session", login.cookie());

        assertThat(forged.statusCode()).isEqualTo(403);
        assertThat(forged.headers().firstValue("Set-Cookie")).isEmpty();
        assertThat(withCookie("GET", "/v1/session", login.cookie()).statusCode()).isEqualTo(200);
    }

    /** Bearer requests come from machines, not browsers: no cookie rides along on its own, so they need no token. */
    @Test
    void aBearerKeyChangesStateWithoutACsrfToken() throws Exception {
        String name = newClientName();

        HttpResponse<String> register = send("POST", "/v1/admin/clients", TestClients.adminKey(port),
                registerBody(name));

        assertThat(register.statusCode()).isEqualTo(201);
        assertThat(adminListsClients()).contains(name);
    }

    /** With a Bearer key the session is not even looked at, so a cookie riding along does not bring the CSRF rule. */
    @Test
    void aBearerKeyWithASessionCookieAlongStillNeedsNoCsrfToken() throws Exception {
        String key = TestClients.register(port, "admin").apiKey();
        String cookie = login(key);
        String name = newClientName();

        HttpResponse<String> register = send(asSession("POST", "/v1/admin/clients", cookie, null, null,
                registerBody(name)).header("Authorization", "Bearer " + key));

        assertThat(register.statusCode()).isEqualTo(201);
        assertThat(adminListsClients()).contains(name);
    }

    @Test
    void aBearerKeyIsAboutTheKeyNotAboutASession() throws Exception {
        String key = TestClients.register(port, "admin").apiKey();
        String cookie = login(key);

        HttpResponse<String> both = http.send(request("GET", "/v1/session").header("Authorization", "Bearer " + key)
                .header("Cookie", "__Host-evs=" + cookie).GET().build(), HttpResponse.BodyHandlers.ofString());

        assertThat(both.statusCode()).isEqualTo(401);
    }

    /** A wrong key is a wrong key: it never falls back to the session cookie that came along. */
    @Test
    void anInvalidBearerKeyIsNotRescuedByAValidCookie() throws Exception {
        String cookie = login(TestClients.register(port, "admin").apiKey());

        HttpResponse<String> response = http.send(request("GET", "/v1/admin/clients")
                .header("Authorization", "Bearer not-a-key").header("Cookie", "__Host-evs=" + cookie).GET().build(),
                HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.body()).isEqualTo(UNAUTHORIZED_BODY);
    }

    @Test
    void apiKeysKeepWorkingAsBefore() throws Exception {
        assertThat(send("GET", "/v1/admin/clients", TestClients.adminKey(port), null).statusCode()).isEqualTo(200);
    }

    private record Login(String cookie, String csrfToken) {
    }

    private Login loginWithCsrf(String key) throws Exception {
        HttpResponse<String> login = send("POST", "/v1/session", key, null);
        assertThat(login.statusCode()).isEqualTo(200);
        return new Login(cookieValue(login.headers().firstValue("Set-Cookie").orElseThrow()),
                (String) parse(login.body()).get("csrfToken"));
    }

    /** Registers a client through the session; a null token or origin leaves that header out. */
    private HttpResponse<String> changeState(String cookie, String csrfToken, String origin, String json)
            throws Exception {
        return send(asSession("POST", "/v1/admin/clients", cookie, csrfToken, origin, json));
    }

    /** A request through the session cookie; a null token, origin or body leaves it out. */
    private HttpRequest.Builder asSession(String method, String path, String cookie, String csrfToken, String origin,
            String json) {
        HttpRequest.Builder request = request(method, path).header("Cookie", "__Host-evs=" + cookie);
        if (json == null) {
            request.method(method, HttpRequest.BodyPublishers.noBody());
        } else {
            request.header("Content-Type", "application/json").method(method, HttpRequest.BodyPublishers.ofString(json));
        }
        if (csrfToken != null) {
            request.header("X-CSRF-Token", csrfToken);
        }
        if (origin != null) {
            request.header("Origin", origin);
        }
        return request;
    }

    private HttpResponse<String> send(HttpRequest.Builder request) throws Exception {
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private String origin() {
        return "http://localhost:" + port;
    }

    private String adminListsClients() throws Exception {
        return send("GET", "/v1/admin/clients", TestClients.adminKey(port), null).body();
    }

    private static String newClientName() {
        return "it-" + java.util.UUID.randomUUID().toString().substring(0, 8);
    }

    private static String registerBody(String name) {
        return "{\"name\": \"" + name + "\", \"scope\": \"client\"}";
    }

    private String login(String key) throws Exception {
        return loginWithCsrf(key).cookie();
    }

    private static String cookieValue(String setCookie) {
        return setCookie.substring("__Host-evs=".length(), setCookie.indexOf(';'));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> clientOf(Map<String, Object> body) {
        return (Map<String, Object>) body.get("client");
    }

    private static Map<String, Object> parse(String json) {
        return JsonParserFactory.getJsonParser().parseMap(json);
    }

    private HttpResponse<String> withCookie(String method, String path, String cookie) throws Exception {
        HttpRequest.Builder request = request(method, path).header("Cookie", "__Host-evs=" + cookie);
        if (method.equals("PUT")) {
            request.header("Content-Type", "application/json")
                    .method(method, HttpRequest.BodyPublishers.ofString("{\"value\": \"x\"}"));
        } else {
            request.method(method, HttpRequest.BodyPublishers.noBody());
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> send(String method, String path, String key, String json) throws Exception {
        HttpRequest.Builder request = request(method, path);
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

    private HttpRequest.Builder request(String method, String path) {
        return HttpRequest.newBuilder(URI.create("http://localhost:" + port + path));
    }
}
