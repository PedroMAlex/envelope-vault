package io.github.pedromalex.vault.adapters.in.web;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Splits the paths of the vault between the API and the console (ADR-0005). The API is everything under
 * {@code /v1}, the Actuator and the error page; the rest belongs to the single page of the console, which is
 * static and public. Every controller lives under {@code /v1}, which {@code ConsoleIT} checks, so the console's
 * share of the paths can never reach one.
 */
final class RequestPaths {

    private RequestPaths() {
    }

    /** The decoded, normalised path: what the container mapped, not the raw text the caller sent. */
    static String pathOf(HttpServletRequest request) {
        String pathInfo = request.getPathInfo();
        return request.getServletPath() + (pathInfo == null ? "" : pathInfo);
    }

    static boolean isApi(String path) {
        return isUnder(path, "/v1") || isUnder(path, "/actuator") || isUnder(path, "/error");
    }

    private static boolean isUnder(String path, String prefix) {
        return path.equals(prefix) || path.startsWith(prefix + "/");
    }
}
