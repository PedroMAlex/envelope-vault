package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.domain.ClientId;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;

/**
 * The two limits of threat T9. Before authentication there is no client yet, only an address, so failed
 * authentications are counted per address. After it, every request is counted per client.
 *
 * <p>Both refusals get the same 429 with a generic body, so a caller cannot tell which limit it hit.
 */
@Component
class RateLimits {

    static final String TOO_MANY_BODY = "{\"error\":\"too_many_requests\",\"message\":\"too many requests; retry later\"}";

    private final RateLimiter failuresPerAddress;
    private final RateLimiter requestsPerClient;

    RateLimits(
            @Value("${vault.rate-limit.ip.max-failures}") int maxFailuresPerAddress,
            @Value("${vault.rate-limit.ip.window}") Duration addressWindow,
            @Value("${vault.rate-limit.client.max-requests}") int maxRequestsPerClient,
            @Value("${vault.rate-limit.client.window}") Duration clientWindow) {
        Clock clock = Clock.systemUTC();
        this.failuresPerAddress = new RateLimiter(maxFailuresPerAddress, addressWindow, clock);
        this.requestsPerClient = new RateLimiter(maxRequestsPerClient, clientWindow, clock);
    }

    /**
     * Counts an authentication attempt from the address before the key is looked at, so that parallel guesses
     * cannot all get in before the first failure is counted.
     *
     * @return empty when the attempt may go on, or how long the address must wait
     */
    Optional<Duration> acquireAuthenticationAttempt(String address) {
        return failuresPerAddress.tryAcquire(address);
    }

    /** Takes back the attempt once the key turned out valid: only failures count against an address. */
    void authenticationSucceeded(String address) {
        failuresPerAddress.release(address);
    }

    /**
     * Counts a failure the key check alone could not see, such as a valid key refused at the console login
     * (ADR-0005). An address already at its limit stays blocked; nothing more is counted.
     */
    void authenticationFailed(String address) {
        failuresPerAddress.tryAcquire(address);
    }

    /** @return empty when the request may go on, or how long the client must wait */
    Optional<Duration> acquireForClient(ClientId client) {
        return requestsPerClient.tryAcquire(client.toString());
    }

    static void writeTooManyRequests(HttpServletResponse response, Duration retryAfter) throws IOException {
        response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
        response.setHeader(HttpHeaders.RETRY_AFTER, Long.toString(retryAfter.toSeconds()));
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write(TOO_MANY_BODY);
    }
}
