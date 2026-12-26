package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.pedromalex.vault.support.IntegrationTest;
import io.github.pedromalex.vault.support.TestClients;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * ADR-0005 decisions 1 and 5, threats T10 and T11: the vault serves the console's single page from its own origin,
 * with the security headers on every response.
 */
@IntegrationTest
class ConsoleIT {

    static final String CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            + "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

    private static final Pattern SCRIPT = Pattern.compile("src=\"(/assets/[^\"]+\\.js)\"");

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping controllerMappings;

    @Test
    void theRootServesTheConsolePageWithoutAnApiKey() throws Exception {
        HttpResponse<String> page = get("/", null);

        assertThat(page.statusCode()).isEqualTo(200);
        assertThat(page.headers().firstValue("Content-Type")).hasValueSatisfying(type -> assertThat(type).startsWith("text/html"));
        assertThat(page.body()).contains("<div id=\"root\"></div>");
        assertSecurityHeaders(page);
    }

    /** The console routes in the browser, so a link to one of its pages must open the same single page. */
    @Test
    void anUnknownConsoleRouteServesTheSamePage() throws Exception {
        HttpResponse<String> route = get("/clients/some-client", null);

        assertThat(route.statusCode()).isEqualTo(200);
        assertThat(route.body()).isEqualTo(get("/", null).body());
        assertSecurityHeaders(route);
    }

    @Test
    void theScriptThePageLoadsIsServedAsJavaScript() throws Exception {
        Matcher script = SCRIPT.matcher(get("/", null).body());
        assertThat(script.find()).as("the page loads its script from /assets").isTrue();

        HttpResponse<String> asset = get(script.group(1), null);

        assertThat(asset.statusCode()).isEqualTo(200);
        assertThat(asset.headers().firstValue("Content-Type")).hasValueSatisfying(type -> assertThat(type).startsWith("text/javascript"));
        assertSecurityHeaders(asset);
    }

    @Test
    void aMissingAssetIsNotFoundInsteadOfThePage() throws Exception {
        assertThat(get("/assets/missing.js", null).statusCode()).isEqualTo(404);
    }

    @Test
    void apiResponsesCarryTheHeadersAndAreNeverStored() throws Exception {
        HttpResponse<String> clients = get("/v1/admin/clients", TestClients.adminKey(port));

        assertThat(clients.statusCode()).isEqualTo(200);
        assertSecurityHeaders(clients);
        assertThat(clients.headers().firstValue("Cache-Control")).hasValue("no-store");
    }

    /** Failure case: serving the console without a key must not open the API, and the refusal is protected too. */
    @ParameterizedTest
    @ValueSource(strings = {"/v1/admin/clients", "/v1/does-not-exist", "/actuator", "/error"})
    void apiPathsStillRequireAnApiKey(String path) throws Exception {
        HttpResponse<String> refused = get(path, null);

        assertThat(refused.statusCode()).isEqualTo(401);
        assertSecurityHeaders(refused);
        assertThat(refused.headers().firstValue("Cache-Control")).hasValue("no-store");
    }

    @Test
    void anUnknownApiPathIsNotFoundInsteadOfThePage() throws Exception {
        HttpResponse<String> unknown = get("/v1/does-not-exist", TestClients.adminKey(port));

        assertThat(unknown.statusCode()).isEqualTo(404);
        assertThat(unknown.body()).doesNotContain("<div id=\"root\">");
    }

    /**
     * The console's paths pass without an API key, so no controller may live among them. Spring Boot's error
     * controller is the one mapping outside /v1, and its path counts as API.
     */
    @Test
    void everyControllerIsMappedUnderTheApiPrefix() {
        assertThat(controllerMappings.getHandlerMethods().keySet())
                .flatMap(info -> info.getPatternValues())
                .isNotEmpty()
                .allSatisfy(pattern -> assertThat(pattern).matches("/v1/.*|/error"));
    }

    private static void assertSecurityHeaders(HttpResponse<String> response) {
        assertThat(response.headers().firstValue("Content-Security-Policy")).hasValue(CSP);
        assertThat(response.headers().firstValue("X-Content-Type-Options")).hasValue("nosniff");
        assertThat(response.headers().firstValue("Referrer-Policy")).hasValue("no-referrer");
    }

    private HttpResponse<String> get(String path, String apiKey) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).GET();
        if (apiKey != null) {
            request.header("Authorization", "Bearer " + apiKey);
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }
}
