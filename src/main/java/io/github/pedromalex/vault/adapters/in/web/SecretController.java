package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.application.ReadSecret;
import io.github.pedromalex.vault.application.StoreSecret;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SensitiveValue;
import java.nio.charset.StandardCharsets;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Secrets by path: {@code PUT /v1/secrets/payments/stripe-key} stores a new version, {@code GET} reads
 * the latest one, and {@code GET ...?version=n} reads a specific one.
 *
 * <p>Not authenticated yet: API keys arrive in week 3 (#17), and nothing is released before that.
 */
@RestController
@RequestMapping("/v1/secrets")
public class SecretController {

    /** Secrets are credentials, not files: 64 KiB fits any key, token or certificate chain. */
    static final int MAX_VALUE_BYTES = 64 * 1024;

    private final StoreSecret storeSecret;
    private final ReadSecret readSecret;

    public SecretController(StoreSecret storeSecret, ReadSecret readSecret) {
        this.storeSecret = storeSecret;
        this.readSecret = readSecret;
    }

    record StoreRequest(String value) {
    }

    record StoredResponse(String path, int version) {
    }

    record SecretResponse(String path, int version, String value) {
    }

    @PutMapping("/{*path}")
    @ResponseStatus(HttpStatus.CREATED)
    StoredResponse store(@PathVariable String path, @RequestBody StoreRequest request) {
        if (request.value() == null || request.value().isEmpty()) {
            throw new InvalidRequestException("the body must have a non-empty \"value\"");
        }
        SecretPath secretPath = toSecretPath(path);
        try (SensitiveValue value = SensitiveValue.ofUtf8(request.value())) {
            if (value.reveal().length > MAX_VALUE_BYTES) {
                throw new InvalidRequestException("the value is larger than 64 KiB");
            }
            StoreSecret.Stored stored = storeSecret.store(secretPath, value);
            return new StoredResponse(stored.path().value(), stored.version());
        }
    }

    @GetMapping("/{*path}")
    SecretResponse read(@PathVariable String path, @RequestParam(name = "version", required = false) String versionParam) {
        SecretPath secretPath = toSecretPath(path);
        Integer version = versionParam == null ? null : parseVersion(versionParam);
        try (ReadSecret.Revealed revealed =
                version == null ? readSecret.read(secretPath) : readSecret.read(secretPath, version)) {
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
