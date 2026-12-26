package io.github.pedromalex.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.support.IntegrationTest;
import io.github.pedromalex.vault.support.TestClients;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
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
    private static final Pattern STYLESHEET = Pattern.compile("href=\"(/assets/[^\"]+\\.css)\"");
    private static final Pattern CSS_URL = Pattern.compile("url\\(\\s*['\"]?([^'\")]+)['\"]?\\s*\\)");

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
        assetThePageLoads(SCRIPT, "text/javascript");
    }

    /**
     * ADR-0005 decision 5 and threat T13: the theme and the Geist fonts come from the vault itself, as the CSP
     * (font-src 'self') demands. A url() pointing at another origin, such as Google Fonts, fails this test.
     */
    @Test
    void theStylesheetAndItsFontsAreServedFromTheVaultItself() throws Exception {
        HttpResponse<String> css = assetThePageLoads(STYLESHEET, "text/css");

        List<String> urls = urlsOfTheVaultItself(css.body());
        assertThat(urls).as("the stylesheet declares the Geist fonts").anySatisfy(url -> assertThat(url).contains("geist"));

        for (String font : urls.stream().filter(url -> url.endsWith(".woff2")).toList()) {
            HttpResponse<Void> file = http.send(request(font).build(), HttpResponse.BodyHandlers.discarding());
            assertThat(file.statusCode()).as(font).isEqualTo(200);
            assertThat(file.headers().firstValue("Content-Type")).as(font).hasValue("font/woff2");
        }
    }

    /** Failure case: the check above must refuse a font from another origin, the way Google Fonts would serve it. */
    @Test
    void aStylesheetWithAFontFromAnotherOriginIsRefused() {
        String googleFonts = "@font-face{font-family:Geist;src:url(/assets/geist.woff2)}"
                + "@font-face{font-family:Geist;src:url(https://fonts.gstatic.com/s/geist/v1/geist.woff2)}";

        assertThatThrownBy(() -> urlsOfTheVaultItself(googleFonts))
                .isInstanceOf(AssertionError.class)
                .hasMessageContaining("https://fonts.gstatic.com");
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

    /** Finds the asset the page loads through the pattern and checks that it is served with its type and headers. */
    private HttpResponse<String> assetThePageLoads(Pattern reference, String contentType) throws Exception {
        Matcher asset = reference.matcher(get("/", null).body());
        assertThat(asset.find()).as("the page loads an asset matching %s", reference).isTrue();

        HttpResponse<String> response = get(asset.group(1), null);

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.headers().firstValue("Content-Type")).hasValueSatisfying(type -> assertThat(type).startsWith(contentType));
        assertSecurityHeaders(response);
        return response;
    }

    /** Every url() of the stylesheet, after checking that each one is a path on the vault, not another origin. */
    private static List<String> urlsOfTheVaultItself(String css) {
        List<String> urls = CSS_URL.matcher(css).results().map(match -> match.group(1)).distinct().toList();
        assertThat(urls).allSatisfy(url -> assertThat(url).startsWith("/assets/"));
        return urls;
    }

    private static void assertSecurityHeaders(HttpResponse<String> response) {
        assertThat(response.headers().firstValue("Content-Security-Policy")).hasValue(CSP);
        assertThat(response.headers().firstValue("X-Content-Type-Options")).hasValue("nosniff");
        assertThat(response.headers().firstValue("Referrer-Policy")).hasValue("no-referrer");
    }

    private HttpResponse<String> get(String path, String apiKey) throws Exception {
        HttpRequest.Builder request = request(path);
        if (apiKey != null) {
            request.header("Authorization", "Bearer " + apiKey);
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).GET();
    }
}
