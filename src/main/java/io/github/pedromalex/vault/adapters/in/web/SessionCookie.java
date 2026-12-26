package io.github.pedromalex.vault.adapters.in.web;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Optional;
import org.springframework.http.ResponseCookie;

/**
 * Everything about the console session cookie in one place (ADR-0005, T10 to T12). {@code __Host-} makes browsers
 * accept it only with {@code Secure}, on {@code Path=/} and without {@code Domain}, so no subdomain can plant one.
 * {@code HttpOnly} keeps it from scripts, and {@code SameSite=Strict} from requests started on other sites.
 */
final class SessionCookie {

    static final String NAME = "__Host-evs";

    private SessionCookie() {
    }

    /** The session value the request carries, if any. */
    static Optional<SessionToken> read(HttpServletRequest request) {
        if (request.getCookies() == null) {
            return Optional.empty();
        }
        for (Cookie cookie : request.getCookies()) {
            if (NAME.equals(cookie.getName())) {
                return Optional.of(new SessionToken(cookie.getValue()));
            }
        }
        return Optional.empty();
    }

    /** No Max-Age: the server decides when the session ends, and the browser drops the cookie when it closes. */
    static String issue(SessionToken token) {
        return base(token.value()).build().toString();
    }

    /** Tells the browser to forget the cookie at once. */
    static String clear() {
        return base("").maxAge(0).build().toString();
    }

    private static ResponseCookie.ResponseCookieBuilder base(String value) {
        return ResponseCookie.from(NAME, value).httpOnly(true).secure(true).sameSite("Strict").path("/");
    }
}
