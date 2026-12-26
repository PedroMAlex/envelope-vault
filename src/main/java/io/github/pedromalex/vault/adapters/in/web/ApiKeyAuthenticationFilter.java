package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.application.AuditConsoleAccess;
import io.github.pedromalex.vault.application.AuthenticateClient;
import io.github.pedromalex.vault.application.AuthenticatedClient;
import io.github.pedromalex.vault.domain.ClientId;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Duration;
import java.util.Optional;
import java.util.Set;
import org.springframework.context.annotation.Lazy;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Requires {@code Authorization: Bearer evk_…} on every API request except health and the bootstrap (T4), and
 * puts the authenticated client, with its policies, on the request for {@link ScopeInterceptor} and the controllers. It runs before anything reads
 * the body, so a caller without a valid key gets nothing but the fixed 401.
 *
 * <p>Without a Bearer key, a console session cookie authenticates instead (ADR-0005). The session gives back only
 * the client's id, and the client is looked up again, so a revoked key ends its sessions on the next request.
 * {@link ScopeInterceptor} keeps sessions to the admin routes.
 *
 * <p>The console's page and assets (ADR-0005) are not {@link RequestPaths#isApi API paths}: they are static and
 * public, so they pass without a key. They carry no data; everything the console shows comes from the API.
 *
 * <p>Missing, malformed, unknown and revoked keys get the same answer, so a caller cannot learn which keys
 * exist or were revoked. The header itself is never logged.
 *
 * <p>It also applies the limits of threat T9 ({@link RateLimits}). An address that failed too often is refused
 * before its key is even looked at, so it cannot keep guessing, and an authenticated client over its limit is
 * refused before the request reaches a controller.
 *
 * <p>A console login that authenticates nobody is recorded in the audit trail as refused, with no client
 * (ADR-0005, decision 6). Like any failed key, it stays counted against the address. The path is the normalised
 * one, so a request Spring MVC routes elsewhere may be recorded as a login; that only adds a refusal to the trail.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
class ApiKeyAuthenticationFilter extends OncePerRequestFilter {

    /** A literal, not built from the class name, so that {@code @RequestAttribute} can use it. */
    static final String CLIENT_ATTRIBUTE = "io.github.pedromalex.vault.authenticatedClient";
    /** Set, with the {@link ActiveSession}, when a console session authenticated the request. */
    static final String SESSION_ATTRIBUTE = "io.github.pedromalex.vault.consoleSession";
    static final String UNAUTHORIZED_BODY = "{\"error\":\"unauthorized\",\"message\":\"a valid API key is required\"}";

    /** Exact paths, after the container normalised them. The bootstrap is guarded by its own one-time token. */
    private static final Set<String> WITHOUT_API_KEY = Set.of("/actuator/health", "/v1/bootstrap");
    private static final String BEARER = "Bearer ";

    private final AuthenticateClient authenticateClient;
    private final RateLimits rateLimits;
    private final ConsoleSessions sessions;
    private final AuditConsoleAccess audit;

    /**
     * The audit is {@link Lazy}: the container builds its filters while the web server starts, ahead of the rest of
     * the context, and the audit trail would pull its keyset along at that point. The keyset is still loaded during
     * startup by the use cases that need it, so a missing keyset keeps failing the start.
     */
    ApiKeyAuthenticationFilter(AuthenticateClient authenticateClient, RateLimits rateLimits, ConsoleSessions sessions,
            @Lazy AuditConsoleAccess audit) {
        this.authenticateClient = authenticateClient;
        this.rateLimits = rateLimits;
        this.sessions = sessions;
        this.audit = audit;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String path = RequestPaths.pathOf(request);
        if (!RequestPaths.isApi(path) || WITHOUT_API_KEY.contains(path)) {
            chain.doFilter(request, response);
            return;
        }
        // Behind the TLS proxy this is the caller's address, taken from X-Forwarded-For by the container,
        // which trusts that header only from internal addresses (server.forward-headers-strategy).
        String address = request.getRemoteAddr();
        Optional<Duration> addressBlocked = rateLimits.acquireAuthenticationAttempt(address);
        if (addressBlocked.isPresent()) {
            RateLimits.writeTooManyRequests(response, addressBlocked.get());
            return;
        }
        // The key is always checked, with no branch around it: a missing header simply authenticates nobody. Only
        // without a Bearer header may a console session stand in, so a wrong key never falls back to a cookie.
        String bearer = bearerToken(request);
        Optional<AuthenticatedClient> byKey = authenticateClient.authenticate(bearer);
        Optional<FoundSession> session = bearer == null ? activeSession(request) : Optional.empty();
        Optional<AuthenticatedClient> bySession = session.flatMap(found -> authenticateClient.reload(found.client()));
        Optional<AuthenticatedClient> client = byKey.or(() -> bySession);
        if (client.isEmpty()) {
            // Only a record, never a step of the authentication: the 401 below goes out on every path, and the
            // failure already counts against the address. The path only decides whether it is a console login.
            if (isLogin(request, path)) {
                audit.sessionRefused(Optional.empty());
            }
            writeUnauthorized(response);
            return;
        }
        rateLimits.authenticationSucceeded(address);
        Optional<Duration> clientBlocked = rateLimits.acquireForClient(client.get().id());
        if (clientBlocked.isPresent()) {
            RateLimits.writeTooManyRequests(response, clientBlocked.get());
            return;
        }
        request.setAttribute(CLIENT_ATTRIBUTE, client.get());
        session.ifPresent(found -> request.setAttribute(SESSION_ATTRIBUTE, found.active()));
        chain.doFilter(request, response);
    }

    /** A session found here is only looked at: {@link ScopeInterceptor} counts it as use once it knows the route. */
    private Optional<FoundSession> activeSession(HttpServletRequest request) {
        return SessionCookie.read(request).flatMap(token -> sessions.peek(token)
                .map(found -> new FoundSession(found.client(),
                        new ActiveSession(token, found.csrfToken(), found.expiresAt()))));
    }

    private static boolean isLogin(HttpServletRequest request, String path) {
        return "POST".equals(request.getMethod()) && SessionController.PATH.equals(path);
    }

    private record FoundSession(ClientId client, ActiveSession active) {
    }

    private static String bearerToken(HttpServletRequest request) {
        String authorization = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (authorization == null || !authorization.startsWith(BEARER)) {
            return null;
        }
        return authorization.substring(BEARER.length());
    }

    static void writeUnauthorized(HttpServletResponse response) throws IOException {
        response.setStatus(HttpStatus.UNAUTHORIZED.value());
        response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write(UNAUTHORIZED_BODY);
    }
}
