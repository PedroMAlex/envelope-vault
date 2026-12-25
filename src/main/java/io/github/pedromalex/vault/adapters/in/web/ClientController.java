package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.application.AuthenticatedClient;
import io.github.pedromalex.vault.application.BootstrapAdmin;
import io.github.pedromalex.vault.application.GrantPolicy;
import io.github.pedromalex.vault.application.IssuedClient;
import io.github.pedromalex.vault.application.RegisterClient;
import io.github.pedromalex.vault.application.RemovePolicy;
import io.github.pedromalex.vault.application.RevokeClient;
import io.github.pedromalex.vault.domain.BootstrapRefusedException;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientScope;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.SensitiveValue;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.UUID;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Clients and their API keys. {@code POST /v1/bootstrap} turns the one-time token into the first admin;
 * {@code POST /v1/admin/clients} registers a client. Both return the new key once, never again.
 * {@code DELETE /v1/admin/clients/{id}/key} revokes a client's key from the next request on.
 * {@code PUT /v1/admin/clients/{id}/policies/payments/*} grants a path policy and {@code DELETE} on the same
 * route removes it, both from the client's next request on (T4).
 *
 * <p>The admin routes need a key with the {@code admin} scope; the bootstrap has its own one-time token.
 */
@RestController
public class ClientController {

    private static final String BEARER = "Bearer ";

    private final BootstrapAdmin bootstrapAdmin;
    private final RegisterClient registerClient;
    private final RevokeClient revokeClient;
    private final GrantPolicy grantPolicy;
    private final RemovePolicy removePolicy;

    public ClientController(BootstrapAdmin bootstrapAdmin, RegisterClient registerClient, RevokeClient revokeClient,
            GrantPolicy grantPolicy, RemovePolicy removePolicy) {
        this.bootstrapAdmin = bootstrapAdmin;
        this.registerClient = registerClient;
        this.revokeClient = revokeClient;
        this.grantPolicy = grantPolicy;
        this.removePolicy = removePolicy;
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
    @WithoutApiKey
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
    @RequiresScope(ClientScope.ADMIN)
    IssuedResponse register(@RequestAttribute(ApiKeyAuthenticationFilter.CLIENT_ATTRIBUTE) AuthenticatedClient admin,
            @RequestBody RegisterRequest request) {
        return toResponse(registerClient.register(admin, name(request.name()), scope(request.scope())));
    }

    @DeleteMapping("/v1/admin/clients/{id}/key")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @RequiresScope(ClientScope.ADMIN)
    void revoke(@RequestAttribute(ApiKeyAuthenticationFilter.CLIENT_ATTRIBUTE) AuthenticatedClient admin,
            @PathVariable UUID id) {
        revokeClient.revoke(admin, new ClientId(id));
    }

    /** Granting a policy the client already has changes nothing, so a retried request is harmless. */
    @PutMapping("/v1/admin/clients/{id}/policies/{*policy}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @RequiresScope(ClientScope.ADMIN)
    void grantPolicy(@RequestAttribute(ApiKeyAuthenticationFilter.CLIENT_ATTRIBUTE) AuthenticatedClient admin,
            @PathVariable UUID id, @PathVariable String policy) {
        grantPolicy.grant(admin, new ClientId(id), toPathPolicy(policy));
    }

    @DeleteMapping("/v1/admin/clients/{id}/policies/{*policy}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @RequiresScope(ClientScope.ADMIN)
    void removePolicy(@RequestAttribute(ApiKeyAuthenticationFilter.CLIENT_ATTRIBUTE) AuthenticatedClient admin,
            @PathVariable UUID id, @PathVariable String policy) {
        removePolicy.remove(admin, new ClientId(id), toPathPolicy(policy));
    }

    /** The {@code {*policy}} capture keeps the leading slash of the remaining path. */
    private static PathPolicy toPathPolicy(String captured) {
        return PathPolicy.parse(captured.startsWith("/") ? captured.substring(1) : captured);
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
