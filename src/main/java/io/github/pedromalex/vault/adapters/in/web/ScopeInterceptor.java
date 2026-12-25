package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.application.AuthenticatedClient;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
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
 */
class ScopeInterceptor implements HandlerInterceptor {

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
        RequiresScope required = requiredScope(method);
        if (required == null || required.value() != client.scope()) {
            throw new ForbiddenException();
        }
        return true;
    }

    private static RequiresScope requiredScope(HandlerMethod method) {
        RequiresScope onMethod = method.getMethodAnnotation(RequiresScope.class);
        return onMethod != null ? onMethod : method.getBeanType().getAnnotation(RequiresScope.class);
    }
}
