package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.application.AuthenticateClient;
import io.github.pedromalex.vault.application.AuthenticatedClient;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Duration;
import java.util.Optional;
import java.util.Set;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Requires {@code Authorization: Bearer evk_…} on every request except health and the bootstrap (T4), and
 * puts the authenticated client, with its policies, on the request for {@link ScopeInterceptor} and the controllers. It runs before anything reads
 * the body, so a caller without a valid key gets nothing but the fixed 401.
 *
 * <p>Missing, malformed, unknown and revoked keys get the same answer, so a caller cannot learn which keys
 * exist or were revoked. The header itself is never logged.
 *
 * <p>It also applies the limits of threat T9 ({@link RateLimits}). An address that failed too often is refused
 * before its key is even looked at, so it cannot keep guessing, and an authenticated client over its limit is
 * refused before the request reaches a controller.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
class ApiKeyAuthenticationFilter extends OncePerRequestFilter {

    /** A literal, not built from the class name, so that {@code @RequestAttribute} can use it. */
    static final String CLIENT_ATTRIBUTE = "io.github.pedromalex.vault.authenticatedClient";
    static final String UNAUTHORIZED_BODY = "{\"error\":\"unauthorized\",\"message\":\"a valid API key is required\"}";

    /** Exact paths, after the container normalised them. The bootstrap is guarded by its own one-time token. */
    private static final Set<String> WITHOUT_API_KEY = Set.of("/actuator/health", "/v1/bootstrap");
    private static final String BEARER = "Bearer ";

    private final AuthenticateClient authenticateClient;
    private final RateLimits rateLimits;

    ApiKeyAuthenticationFilter(AuthenticateClient authenticateClient, RateLimits rateLimits) {
        this.authenticateClient = authenticateClient;
        this.rateLimits = rateLimits;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (WITHOUT_API_KEY.contains(pathOf(request))) {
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
        Optional<AuthenticatedClient> client = authenticateClient.authenticate(bearerToken(request));
        if (client.isEmpty()) {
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
        chain.doFilter(request, response);
    }

    /** The decoded, normalised path: what the container mapped, not the raw text the caller sent. */
    private static String pathOf(HttpServletRequest request) {
        String pathInfo = request.getPathInfo();
        return request.getServletPath() + (pathInfo == null ? "" : pathInfo);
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
