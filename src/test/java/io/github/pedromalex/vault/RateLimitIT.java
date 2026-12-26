package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.pedromalex.vault.support.IntegrationTest;
import io.github.pedromalex.vault.support.TestClients;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.TestPropertySource;

/**
 * T9: authentication failures are limited per address, authenticated requests per client. Small limits and
 * an hour-long window keep the test fast and free of timing. The test talks to the vault the way the TLS proxy
 * does, from a trusted internal address that names the caller in {@code X-Forwarded-For}, so each test can
 * pose as its own caller. A caller that is not a trusted proxy cannot pose as anyone: its header is ignored.
 *
 * <p>The limits differ from the shared context's, so this class gets a Spring context of its own. The admin
 * key that registers the clients counts against the client limit too, so the clients get no policies: listing
 * secrets still answers 200, and each registration costs one admin request instead of two.
 */
@IntegrationTest
@TestPropertySource(properties = {
        "vault.rate-limit.ip.max-failures=3",
        "vault.rate-limit.ip.window=1h",
        "vault.rate-limit.client.max-requests=20",
        "vault.rate-limit.client.window=1h",
        // Only IPv4 loopback plays the trusted proxy here, so a request over IPv6 loopback is an untrusted
        // caller. A regular expression: the dots match themselves too.
        "server.tomcat.remoteip.internal-proxies=127.0.0.1"})
class RateLimitIT {

    private static final String TOO_MANY_BODY =
            "{\"error\":\"too_many_requests\",\"message\":\"too many requests; retry later\"}";
    private static final String WRONG_KEY = "evk_" + "A".repeat(43);
    private static final AtomicInteger NEXT_ADDRESS = new AtomicInteger(1);

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;

    @Test
    void anAddressWithTooManyAuthenticationFailuresGets429EvenWithAValidKey() throws Exception {
        String key = TestClients.register(port, "client").apiKey();
        String address = newAddress();
        for (int i = 0; i < 3; i++) {
            assertThat(get(WRONG_KEY, address).statusCode()).isEqualTo(401);
        }

        HttpResponse<String> blocked = get(key, address);
        HttpResponse<String> stillGuessing = get(WRONG_KEY, address);

        assertThat(blocked.statusCode()).isEqualTo(429);
        assertThat(blocked.body()).isEqualTo(TOO_MANY_BODY);
        assertThat(blocked.headers().firstValue("Retry-After")).hasValueSatisfying(seconds ->
                assertThat(Long.parseLong(seconds)).isBetween(1L, 3600L));
        assertThat(stillGuessing.statusCode()).isEqualTo(429);
        assertThat(stillGuessing.body()).isEqualTo(TOO_MANY_BODY);
        assertThat(get(key, newAddress()).statusCode()).isEqualTo(200);
    }

    @Test
    void successfulRequestsDoNotCountTowardsTheAddressLimit() throws Exception {
        String address = newAddress();
        for (int i = 0; i < 4; i++) {
            String key = TestClients.register(port, "client").apiKey();
            assertThat(get(key, address).statusCode()).isEqualTo(200);
        }

        for (int i = 0; i < 3; i++) {
            assertThat(get(WRONG_KEY, address).statusCode()).as("failure %d", i + 1).isEqualTo(401);
        }
        assertThat(get(WRONG_KEY, address).statusCode()).isEqualTo(429);
    }

    @Test
    void aClientOverItsLimitGets429FromAnyAddressWhileOtherClientsGoOn() throws Exception {
        String key = TestClients.register(port, "client").apiKey();
        String other = TestClients.register(port, "client").apiKey();
        for (int i = 0; i < 20; i++) {
            assertThat(get(key, newAddress()).statusCode()).as("request %d", i + 1).isEqualTo(200);
        }

        HttpResponse<String> over = get(key, newAddress());

        assertThat(over.statusCode()).isEqualTo(429);
        assertThat(over.body()).isEqualTo(TOO_MANY_BODY);
        assertThat(over.headers().firstValue("Retry-After")).hasValueSatisfying(seconds ->
                assertThat(Long.parseLong(seconds)).isBetween(1L, 3600L));
        assertThat(get(other, newAddress()).statusCode()).isEqualTo(200);
    }

    @Test
    void aRefusedRequestDoesNotCountAsAnAuthenticationFailure() throws Exception {
        String key = TestClients.register(port, "client").apiKey();
        String address = newAddress();
        for (int i = 0; i < 20; i++) {
            get(key, newAddress());
        }

        for (int i = 0; i < 4; i++) {
            assertThat(get(key, address).statusCode()).isEqualTo(429);
        }
        String fresh = TestClients.register(port, "client").apiKey();
        assertThat(get(fresh, address).statusCode()).isEqualTo(200);
    }

    /** ADR-0005: a refused console login is an authentication failure, even when the key itself is valid. */
    @Test
    void refusedConsoleLoginsFromOneAddressGet429AfterTheLimit() throws Exception {
        String clientKey = TestClients.register(port, "client").apiKey();
        String adminKey = TestClients.register(port, "admin").apiKey();
        String address = newAddress();
        for (int i = 0; i < 3; i++) {
            assertThat(login(clientKey, address).statusCode()).as("refusal %d", i + 1).isEqualTo(401);
        }

        HttpResponse<String> blocked = login(adminKey, address);

        assertThat(blocked.statusCode()).isEqualTo(429);
        assertThat(blocked.body()).isEqualTo(TOO_MANY_BODY);
        assertThat(blocked.headers().firstValue("Set-Cookie")).isEmpty();
        assertThat(login(adminKey, newAddress()).statusCode()).isEqualTo(200);
    }

    @Test
    void loginsWithAWrongKeyFromOneAddressGet429AfterTheLimit() throws Exception {
        String adminKey = TestClients.register(port, "admin").apiKey();
        String address = newAddress();
        for (int i = 0; i < 3; i++) {
            assertThat(login(WRONG_KEY, address).statusCode()).as("refusal %d", i + 1).isEqualTo(401);
        }

        assertThat(login(adminKey, address).statusCode()).isEqualTo(429);
    }

    @Test
    void aCallerThatIsNotATrustedProxyCannotChooseItsAddress() throws Exception {
        String key = TestClients.register(port, "client").apiKey();
        for (int i = 0; i < 3; i++) {
            assertThat(getFromUntrustedCaller(WRONG_KEY, newAddress()).statusCode()).isEqualTo(401);
        }

        HttpResponse<String> blocked = getFromUntrustedCaller(key, newAddress());

        assertThat(blocked.statusCode()).isEqualTo(429);
        assertThat(blocked.body()).isEqualTo(TOO_MANY_BODY);
    }

    /** As the TLS proxy: from IPv4 loopback, the trusted address, naming the caller in X-Forwarded-For. */
    private HttpResponse<String> get(String key, String address) throws Exception {
        return send("127.0.0.1", key, address);
    }

    private HttpResponse<String> login(String key, String address) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/v1/session"))
                .header("Authorization", "Bearer " + key)
                .header("X-Forwarded-For", address)
                .POST(HttpRequest.BodyPublishers.noBody())
                .build();
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }

    /** From IPv6 loopback, which is not trusted, with an X-Forwarded-For the caller made up. */
    private HttpResponse<String> getFromUntrustedCaller(String key, String claimedAddress) throws Exception {
        return send("[::1]", key, claimedAddress);
    }

    private HttpResponse<String> send(String host, String key, String address) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://" + host + ":" + port + "/v1/secrets"))
                .header("Authorization", "Bearer " + key)
                .header("X-Forwarded-For", address)
                .GET()
                .build();
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }

    /** Addresses from TEST-NET-3 (RFC 5737), one per call. */
    private static String newAddress() {
        int n = NEXT_ADDRESS.getAndIncrement();
        return "203.0." + (113 + n / 250) + "." + (1 + n % 250);
    }
}
