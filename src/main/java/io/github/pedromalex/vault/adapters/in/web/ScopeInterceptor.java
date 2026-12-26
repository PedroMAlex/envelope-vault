package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.application.AuditConsoleAccess;
import io.github.pedromalex.vault.application.AuthenticatedClient;
import io.github.pedromalex.vault.domain.ClientScope;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Optional;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;

/**
 * Checks the scope on the controller method Spring MVC actually picked, instead of guessing it from the
 * path. The servlet container normalises the path the filter sees, but Spring MVC routes on the raw one, so
 * {@code /v1/secrets/../bootstrap} looks like the bootstrap to the filter and reaches the secret routes
 * here. Deciding on the handler closes that gap for the controllers, and a controller method nobody
 * annotated is refused (deny by default).
 *
 * <p>The Actuator has its own handler mapping, which does not run this interceptor. That is acceptable only
 * because health is the single Actuator endpoint that exists at all (T7): there is no other endpoint a
 * normalised {@code /actuator/health} could be routed to.
 *
 * <p>A console session (ADR-0005) reaches only admin routes: anywhere else it answers as if nothing was presented,
 * so it never stands in for a client key. The login takes an admin key only, and the session routes a session only.
 * A login refused here came with a valid key or session, so the filter already took back the address's attempt: it
 * is counted again as an authentication failure (T9) and recorded in the audit trail with its client (ADR-0005).
 */
class ScopeInterceptor implements HandlerInterceptor {

    private final ConsoleSessions sessions;
    private final RateLimits rateLimits;
    private final AuditConsoleAccess audit;

    ScopeInterceptor(ConsoleSessions sessions, RateLimits rateLimits, AuditConsoleAccess audit) {
        this.sessions = sessions;
        this.rateLimits = rateLimits;
        this.audit = audit;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        // Unknown routes and Spring's error page carry no data; the filter already demanded a key for them.
        if (!(handler instanceof HandlerMethod method) || request.getDispatcherType() == DispatcherType.ERROR) {
            return true;
        }
        if (method.hasMethodAnnotation(WithoutApiKey.class)) {
            return true;
        }
        if (!(request.getAttribute(ApiKeyAuthenticationFilter.CLIENT_ATTRIBUTE) instanceof AuthenticatedClient client)) {
            ApiKeyAuthenticationFilter.writeUnauthorized(response);
            return false;
        }
        ActiveSession session = request.getAttribute(ApiKeyAuthenticationFilter.SESSION_ATTRIBUTE)
                instanceof ActiveSession found ? found : null;
        boolean bySession = session != null;
        RequiresScope required = requiredScope(method);
        // The order matters: the session rules come before the scope check, so a session is never told "forbidden"
        // (403) where a missing credential would be told "unauthorized" (401).
        if (method.hasMethodAnnotation(SessionLogin.class)) {
            boolean allowed = !bySession && client.scope() == ClientScope.ADMIN;
            if (!allowed) {
                rateLimits.authenticationFailed(request.getRemoteAddr());
                audit.loginRefused(Optional.of(client.id()));
            }
            return allowedOr401(response, allowed);
        }
        if (method.hasMethodAnnotation(RequiresSession.class)) {
            return bySession ? counted(request, response, method, session) : allowedOr401(response, false);
        }
        if (bySession) {
            boolean adminRoute = required != null && required.value() == ClientScope.ADMIN;
            // Until the CSRF token of #61 exists, a session only reads: SameSite alone guards no mutation (ADR-0005).
            boolean reading = isRead(request);
            return adminRoute && reading ? counted(request, response, method, session) : allowedOr401(response, false);
        }
        if (required == null || required.value() != client.scope()) {
            throw new ForbiddenException();
        }
        return true;
    }

    /**
     * Counts the request as use of the session, now that the route is known; reading the session itself is not use,
     * or a console polling it would never time out while left alone. A session that ended meanwhile is 401.
     */
    private boolean counted(HttpServletRequest request, HttpServletResponse response, HandlerMethod method,
            ActiveSession session) throws Exception {
        boolean readingTheSession = method.hasMethodAnnotation(RequiresSession.class) && isRead(request);
        if (readingTheSession) {
            return true;
        }
        return allowedOr401(response, sessions.touch(session.token()).isPresent());
    }

    private static boolean isRead(HttpServletRequest request) {
        return "GET".equals(request.getMethod()) || "HEAD".equals(request.getMethod());
    }

    private static boolean allowedOr401(HttpServletResponse response, boolean allowed) throws Exception {
        if (!allowed) {
            ApiKeyAuthenticationFilter.writeUnauthorized(response);
        }
        return allowed;
    }

    private static RequiresScope requiredScope(HandlerMethod method) {
        RequiresScope onMethod = method.getMethodAnnotation(RequiresScope.class);
        return onMethod != null ? onMethod : method.getBeanType().getAnnotation(RequiresScope.class);
    }
}
