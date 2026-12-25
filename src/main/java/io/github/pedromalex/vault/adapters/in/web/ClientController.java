package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.application.BootstrapAdmin;
import io.github.pedromalex.vault.application.IssuedClient;
import io.github.pedromalex.vault.application.RegisterClient;
import io.github.pedromalex.vault.domain.BootstrapRefusedException;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientScope;
import io.github.pedromalex.vault.domain.SensitiveValue;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Clients and their API keys. {@code POST /v1/bootstrap} turns the one-time token into the first admin;
 * {@code POST /v1/admin/clients} registers a client. Both return the new key once, never again.
 *
 * <p>The admin route is not authenticated yet: API key checks arrive with #17, and nothing is released
 * before that.
 */
@RestController
public class ClientController {

    private static final String BEARER = "Bearer ";

    private final BootstrapAdmin bootstrapAdmin;
    private final RegisterClient registerClient;

    public ClientController(BootstrapAdmin bootstrapAdmin, RegisterClient registerClient) {
        this.bootstrapAdmin = bootstrapAdmin;
        this.registerClient = registerClient;
    }

    record BootstrapRequest(String name) {
    }

    record RegisterRequest(String name, String scope) {
    }

    /**
     * The only response that carries a key in clear. Spring prints response objects at TRACE level, so
     * {@code toString()} masks the key (T7); Jackson writes the components, not {@code toString()}.
     */
    record IssuedResponse(String id, String name, String scope, String apiKey) {
        @Override
        public String toString() {
            return "IssuedResponse[id=" + id + ", name=" + name + ", scope=" + scope + ", apiKey=***]";
        }
    }

    @PostMapping("/v1/bootstrap")
    @ResponseStatus(HttpStatus.CREATED)
    IssuedResponse bootstrap(
            @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @RequestBody BootstrapRequest request) {
        if (authorization == null || !authorization.startsWith(BEARER)) {
            throw new BootstrapRefusedException();
        }
        try (SensitiveValue token = SensitiveValue.ofUtf8(authorization.substring(BEARER.length()))) {
            return toResponse(bootstrapAdmin.bootstrap(token, name(request.name())));
        }
    }

    @PostMapping("/v1/admin/clients")
    @ResponseStatus(HttpStatus.CREATED)
    IssuedResponse register(@RequestBody RegisterRequest request) {
        return toResponse(registerClient.register(name(request.name()), scope(request.scope())));
    }

    private static ClientName name(String raw) {
        try {
            return ClientName.of(raw);
        } catch (IllegalArgumentException e) {
            throw new InvalidRequestException(e.getMessage());
        }
    }

    private static ClientScope scope(String raw) {
        if ("client".equals(raw)) {
            return ClientScope.CLIENT;
        }
        if ("admin".equals(raw)) {
            return ClientScope.ADMIN;
        }
        throw new InvalidRequestException("\"scope\" must be \"client\" or \"admin\"");
    }

    private static IssuedResponse toResponse(IssuedClient issued) {
        try (SensitiveValue key = issued.key().value()) {
            return new IssuedResponse(issued.id().toString(), issued.name().value(),
                    issued.scope().name().toLowerCase(Locale.ROOT), new String(key.reveal(), StandardCharsets.UTF_8));
        }
    }
}
