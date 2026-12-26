package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.application.AuditConsoleAccess;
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
 *
 * <p>A login and a logout enter the audit trail (ADR-0005, decision 6), and neither happens if its entry cannot be
 * written (ADR-0004). Refused logins are recorded where they are refused: {@link ApiKeyAuthenticationFilter} and
 * {@link ScopeInterceptor}.
 */
@RestController
@RequiresScope(ClientScope.ADMIN)
public class SessionController {

    static final String PATH = "/v1/session";

    private final ConsoleSessions sessions;
    private final AuditConsoleAccess audit;

    SessionController(ConsoleSessions sessions, AuditConsoleAccess audit) {
        this.sessions = sessions;
        this.audit = audit;
    }

    record ClientResponse(String id, String name) {
    }

    record SessionResponse(ClientResponse client, Instant expiresAt, String csrfToken) {
    }

    /**
     * The session is opened before its entry is written, and closed again if the entry fails, so no session ever
     * lives without its trace. A cookie the browser still held is closed once the login went through: every login
     * starts a fresh session.
     */
    @PostMapping(PATH)
    @SessionLogin
    SessionResponse login(@RequestAttribute(ApiKeyAuthenticationFilter.CLIENT_ATTRIBUTE) AuthenticatedClient admin,
            HttpServletRequest request, HttpServletResponse response) {
        ConsoleSessions.Opened opened = sessions.open(admin.id());
        try {
            audit.loggedIn(admin.id());
        } catch (RuntimeException notRecorded) {
            sessions.close(opened.token());
            throw notRecorded;
        }
        SessionCookie.read(request).ifPresent(sessions::close);
        response.addHeader(HttpHeaders.SET_COOKIE, SessionCookie.issue(opened.token()));
        return new SessionResponse(toResponse(admin), opened.expiresAt(), opened.csrfToken().value());
    }

    @GetMapping(PATH)
    @RequiresSession
    SessionResponse current(@RequestAttribute(ApiKeyAuthenticationFilter.CLIENT_ATTRIBUTE) AuthenticatedClient admin,
            @RequestAttribute(ApiKeyAuthenticationFilter.SESSION_ATTRIBUTE) ActiveSession session) {
        return new SessionResponse(toResponse(admin), session.expiresAt(), session.csrfToken().value());
    }

    @DeleteMapping(PATH)
    @RequiresSession
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void logout(@RequestAttribute(ApiKeyAuthenticationFilter.CLIENT_ATTRIBUTE) AuthenticatedClient admin,
            @RequestAttribute(ApiKeyAuthenticationFilter.SESSION_ATTRIBUTE) ActiveSession session,
            HttpServletResponse response) {
        // Recorded first: if the entry fails, the session stays open and the logout is denied.
        audit.loggedOut(admin.id());
        sessions.close(session.token());
        response.addHeader(HttpHeaders.SET_COOKIE, SessionCookie.clear());
    }

    private static ClientResponse toResponse(AuthenticatedClient admin) {
        return new ClientResponse(admin.id().toString(), admin.client().name().value());
    }
}
