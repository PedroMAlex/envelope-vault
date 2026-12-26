package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.application.AuthenticatedClient;
import io.github.pedromalex.vault.domain.ClientScope;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Instant;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * The console session (ADR-0005, T12). {@code POST /v1/session} trades an admin API key, once, for a session in a
 * cookie scripts cannot read; the key is neither kept nor sent back. {@code GET /v1/session} says who is logged in
 * and when the session ends, without counting as use. {@code DELETE /v1/session} ends it on the server.
 *
 * <p>The login and {@code GET /v1/session} also give the session's CSRF token (ADR-0005, decision 4; T11), the same
 * one for as long as the session lasts, so the console can hold it in memory only and read it again after a reload.
 * No other origin can read these answers, as the vault enables no CORS.
 *
 * <p>{@code GET} and {@code DELETE} answer only through the cookie: a request with a Bearer key is about that key,
 * not about a session, so it gets 401 here even if a cookie comes along.
 */
@RestController
@RequiresScope(ClientScope.ADMIN)
public class SessionController {

    private final ConsoleSessions sessions;

    SessionController(ConsoleSessions sessions) {
        this.sessions = sessions;
    }

    record ClientResponse(String id, String name) {
    }

    record SessionResponse(ClientResponse client, Instant expiresAt, String csrfToken) {
    }

    /** A cookie the browser still held is closed first: every login starts a fresh session. */
    @PostMapping("/v1/session")
    @SessionLogin
    SessionResponse login(@RequestAttribute(ApiKeyAuthenticationFilter.CLIENT_ATTRIBUTE) AuthenticatedClient admin,
            HttpServletRequest request, HttpServletResponse response) {
        SessionCookie.read(request).ifPresent(sessions::close);
        ConsoleSessions.Opened opened = sessions.open(admin.id());
        response.addHeader(HttpHeaders.SET_COOKIE, SessionCookie.issue(opened.token()));
        return new SessionResponse(toResponse(admin), opened.expiresAt(), opened.csrfToken().value());
    }

    @GetMapping("/v1/session")
    @RequiresSession
    SessionResponse current(@RequestAttribute(ApiKeyAuthenticationFilter.CLIENT_ATTRIBUTE) AuthenticatedClient admin,
            @RequestAttribute(ApiKeyAuthenticationFilter.SESSION_ATTRIBUTE) ActiveSession session) {
        return new SessionResponse(toResponse(admin), session.expiresAt(), session.csrfToken().value());
    }

    @DeleteMapping("/v1/session")
    @RequiresSession
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void logout(@RequestAttribute(ApiKeyAuthenticationFilter.SESSION_ATTRIBUTE) ActiveSession session,
            HttpServletResponse response) {
        sessions.close(session.token());
        response.addHeader(HttpHeaders.SET_COOKIE, SessionCookie.clear());
    }

    private static ClientResponse toResponse(AuthenticatedClient admin) {
        return new ClientResponse(admin.id().toString(), admin.client().name().value());
    }
}
