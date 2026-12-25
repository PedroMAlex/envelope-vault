package io.github.pedromalex.vault.support;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * API keys for integration tests: the first admin's, from the shared bootstrap, and fresh ones registered
 * through the API with that admin key. Every key is created during the run; none is committed.
 */
public final class TestClients {

    private static final Pattern API_KEY = Pattern.compile("\"apiKey\":\"(evk_[A-Za-z0-9_-]{43})\"");
    private static final Pattern ID = Pattern.compile("\"id\":\"([0-9a-f-]{36})\"");

    /** A client as issued by the API: its id and its key in clear. */
    public record Issued(String id, String apiKey) {
        @Override
        public String toString() {
            return "Issued[id=" + id + ", apiKey=***]";
        }
    }

    private TestClients() {
    }

    public static String adminKey(int port) throws Exception {
        return find(API_KEY, TestBootstrap.firstBootstrap(port).body());
    }

    /**
     * Registers a new client with a unique name and the given scope ("client" or "admin"), then grants it each
     * policy, such as {@code "it/*"}. A client without policies reaches no secret.
     */
    public static Issued register(int port, String scope, String... policies) throws Exception {
        String name = "it-" + UUID.randomUUID().toString().substring(0, 8);
        HttpResponse<String> response = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/v1/admin/clients"))
                        .header("Content-Type", "application/json")
                        .header("Authorization", "Bearer " + adminKey(port))
                        .POST(HttpRequest.BodyPublishers.ofString(
                                "{\"name\": \"" + name + "\", \"scope\": \"" + scope + "\"}"))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 201) {
            throw new IllegalStateException("registering a test client answered " + response.statusCode());
        }
        Issued issued = new Issued(find(ID, response.body()), find(API_KEY, response.body()));
        for (String policy : policies) {
            grant(port, issued.id(), policy);
        }
        return issued;
    }

    /** Grants a path policy through the admin API. */
    public static void grant(int port, String clientId, String policy) throws Exception {
        HttpResponse<String> response = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create(
                                "http://localhost:" + port + "/v1/admin/clients/" + clientId + "/policies/" + policy))
                        .header("Authorization", "Bearer " + adminKey(port))
                        .PUT(HttpRequest.BodyPublishers.noBody())
                        .build(),
                HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 204) {
            throw new IllegalStateException("granting a test policy answered " + response.statusCode());
        }
    }

    private static String find(Pattern pattern, String body) {
        Matcher matcher = pattern.matcher(body);
        if (!matcher.find()) {
            throw new IllegalStateException("the response has no " + pattern.pattern());
        }
        return matcher.group(1);
    }
}
