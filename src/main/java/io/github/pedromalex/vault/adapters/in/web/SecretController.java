package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.application.AuthenticatedClient;
import io.github.pedromalex.vault.application.DeleteSecret;
import io.github.pedromalex.vault.application.ListSecrets;
import io.github.pedromalex.vault.application.ReadSecret;
import io.github.pedromalex.vault.application.StoreSecret;
import io.github.pedromalex.vault.domain.ClientScope;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SensitiveValue;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Secrets by path: {@code PUT /v1/secrets/payments/stripe-key} stores a new version, {@code GET} reads
 * the latest one, {@code GET ...?version=n} reads a specific one, and {@code DELETE} removes the secret
 * with every version. {@code GET /v1/secrets?prefix=payments} lists paths and version numbers.
 *
 * <p>Only keys with the {@code client} scope reach these routes: an admin manages clients but never sees a
 * secret value (separation of duties). Each client works only within its path policies; any other path
 * answers the same 404 as a missing secret (T4, T9).
 */
@RestController
@RequiresScope(ClientScope.CLIENT)
@RequestMapping("/v1/secrets")
public class SecretController {

    /** Secrets are credentials, not files: 64 KiB fits any key, token or certificate chain. */
    static final int MAX_VALUE_BYTES = 64 * 1024;

    private final StoreSecret storeSecret;
    private final ReadSecret readSecret;
    private final ListSecrets listSecrets;
    private final DeleteSecret deleteSecret;

    public SecretController(
            StoreSecret storeSecret, ReadSecret readSecret, ListSecrets listSecrets, DeleteSecret deleteSecret) {
        this.storeSecret = storeSecret;
        this.readSecret = readSecret;
        this.listSecrets = listSecrets;
        this.deleteSecret = deleteSecret;
    }

    /**
     * Spring prints request and response objects at TRACE level, so these records mask the value in
     * {@code toString()} (T7). Jackson reads and writes the components, not {@code toString()}.
     */
    record StoreRequest(String value) {
        @Override
        public String toString() {
            return "StoreRequest[value=***]";
        }
    }

    record StoredResponse(String path, int version) {
    }

    record SecretResponse(String path, int version, String value) {
        @Override
        public String toString() {
            return "SecretResponse[path=" + path + ", version=" + version + ", value=***]";
        }
    }

    record SummaryResponse(String path, List<Integer> versions) {
    }

    record ListResponse(List<SummaryResponse> secrets) {
    }

    /** The exact path {@code /v1/secrets} is more specific than {@code /{*path}}, so it wins here. */
    @GetMapping
    ListResponse list(@RequestAttribute(ApiKeyAuthenticationFilter.CLIENT_ATTRIBUTE) AuthenticatedClient caller,
            @RequestParam(name = "prefix", required = false) String prefix) {
        Optional<SecretPath> scope = prefix == null ? Optional.empty() : Optional.of(SecretPath.of(prefix));
        return new ListResponse(listSecrets.list(caller.policies(), scope).stream()
                .map(summary -> new SummaryResponse(summary.path().value(), summary.versions()))
                .toList());
    }

    @DeleteMapping("/{*path}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void delete(@RequestAttribute(ApiKeyAuthenticationFilter.CLIENT_ATTRIBUTE) AuthenticatedClient caller,
            @PathVariable String path) {
        deleteSecret.delete(caller.policies(), toSecretPath(path));
    }

    @PutMapping("/{*path}")
    @ResponseStatus(HttpStatus.CREATED)
    StoredResponse store(@RequestAttribute(ApiKeyAuthenticationFilter.CLIENT_ATTRIBUTE) AuthenticatedClient caller,
            @PathVariable String path, @RequestBody StoreRequest request) {
        if (request.value() == null || request.value().isEmpty()) {
            throw new InvalidRequestException("the body must have a non-empty \"value\"");
        }
        SecretPath secretPath = toSecretPath(path);
        try (SensitiveValue value = SensitiveValue.ofUtf8(request.value())) {
            if (value.reveal().length > MAX_VALUE_BYTES) {
                throw new InvalidRequestException("the value is larger than 64 KiB");
            }
            StoreSecret.Stored stored = storeSecret.store(caller.policies(), secretPath, value);
            return new StoredResponse(stored.path().value(), stored.version());
        }
    }

    @GetMapping("/{*path}")
    SecretResponse read(@RequestAttribute(ApiKeyAuthenticationFilter.CLIENT_ATTRIBUTE) AuthenticatedClient caller,
            @PathVariable String path, @RequestParam(name = "version", required = false) String versionParam) {
        SecretPath secretPath = toSecretPath(path);
        Integer version = versionParam == null ? null : parseVersion(versionParam);
        try (ReadSecret.Revealed revealed =
                version == null
                        ? readSecret.read(caller.policies(), secretPath)
                        : readSecret.read(caller.policies(), secretPath, version)) {
            return new SecretResponse(revealed.path().value(), revealed.version(),
                    new String(revealed.value().reveal(), StandardCharsets.UTF_8));
        }
    }

    /** Present but empty, non-numeric or below 1 is an error: never fall back to the latest version. */
    private static int parseVersion(String raw) {
        try {
            int version = Integer.parseInt(raw);
            if (version >= 1) {
                return version;
            }
        } catch (NumberFormatException e) {
            // falls through to the error below
        }
        throw new InvalidRequestException("\"version\" must be a whole number starting at 1");
    }

    /** The {@code {*path}} capture keeps the leading slash of the remaining path. */
    private static SecretPath toSecretPath(String captured) {
        return SecretPath.of(captured.startsWith("/") ? captured.substring(1) : captured);
    }
}
