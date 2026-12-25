import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.aead.AeadConfig;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Removes a retired key from the master keyset file, once the vault allows its destruction (T3, ADR-0002).
 *
 * <p>The vault never writes the keyset, so the operator runs this. It asks the vault first: the key must be in the
 * {@code destroyable} stage, which means no stored version references it and the grace period has passed. Otherwise
 * it refuses and changes nothing. The new keyset replaces the old file in one atomic move, readable by its owner
 * only (0400). Restart the vault afterwards: it records the destruction in the audit trail when it starts.
 *
 * <p>Run through scripts/destroy-master-key.sh, which builds the classpath.
 */
public class DestroyMasterKey {

    public static void main(String[] args) throws Exception {
        if (args.length != 2) {
            fail(2, "usage: DestroyMasterKey <master-keyset-file> <key-id>");
        }
        Path file = Path.of(args[0]);
        int keyId = Integer.parseInt(args[1]);
        String url = requiredEnv("VAULT_URL");
        String apiKey = requiredEnv("VAULT_ADMIN_API_KEY");

        requireDestroyable(url, apiKey, keyId);

        AeadConfig.register();
        KeysetHandle current = TinkJsonProtoKeysetFormat.parseKeyset(Files.readString(file, StandardCharsets.UTF_8),
                RegistryConfiguration.get(), InsecureSecretKeyAccess.get());
        int index = indexOf(current, keyId);
        if (index < 0) {
            fail(1, "the keyset in " + file + " does not hold key " + keyId + "; nothing to do");
        }
        if (current.getAt(index).isPrimary()) {
            fail(1, "key " + keyId + " is the primary of " + file + "; refusing to destroy it");
        }
        KeysetHandle remaining = KeysetHandle.newBuilder(current).deleteAt(index).build();
        replace(file, TinkJsonProtoKeysetFormat.serializeKeyset(remaining, RegistryConfiguration.get(),
                InsecureSecretKeyAccess.get()));

        System.out.println("Key " + keyId + " was removed from " + file + ". Restart the vault: it records the"
                + " destruction in the audit trail when it starts.");
    }

    /** Asks the vault where the key stands; only the vault knows whether any version still references it. */
    private static void requireDestroyable(String url, String apiKey, int keyId) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(url.replaceAll("/+$", "") + "/v1/admin/kek/rotate"))
                .header("Authorization", "Bearer " + apiKey)
                .GET()
                .build();
        HttpResponse<String> response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            fail(1, "the vault answered " + response.statusCode() + " to GET /v1/admin/kek/rotate");
        }
        JsonNode progress = JsonMapper.builder().build().readTree(response.body());
        if (progress.path("primaryKeyId").asInt() == keyId) {
            fail(1, "key " + keyId + " is the primary the vault uses; refusing to destroy it");
        }
        for (JsonNode retired : progress.path("retiredKeys")) {
            if (retired.path("keyId").asInt() == keyId) {
                String stage = retired.path("stage").asString();
                if (!stage.equals("destroyable")) {
                    String from = stage.equals("disabled")
                            ? "; its destruction is allowed from " + retired.path("destroyableAt").asString()
                            : "";
                    fail(1, "the vault says key " + keyId + " is " + stage + ", not destroyable" + from);
                }
                return;
            }
        }
        fail(1, "the vault has no retired key " + keyId + "; only a key a rotation retired can be destroyed");
    }

    private static int indexOf(KeysetHandle keyset, int keyId) {
        for (int i = 0; i < keyset.size(); i++) {
            if (keyset.getAt(i).getId() == keyId) {
                return i;
            }
        }
        return -1;
    }

    /** Writes next to the file, owner-only from the first byte, then moves it over the old one in one step. */
    private static void replace(Path file, String json) throws Exception {
        Path directory = file.toAbsolutePath().getParent();
        Path next = Files.createTempFile(directory, ".keyset", ".json",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try {
            Files.writeString(next, json, StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(next, PosixFilePermissions.fromString("r--------"));
            Files.move(next, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(next);
        }
    }

    private static String requiredEnv(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            fail(2, name + " is not set");
        }
        return value.strip();
    }

    private static void fail(int status, String message) {
        System.err.println(message);
        System.exit(status);
    }
}
