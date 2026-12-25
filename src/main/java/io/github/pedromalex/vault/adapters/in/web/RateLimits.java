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

    /** @return how long the address must wait, when it already failed to authenticate too often */
    Optional<Duration> addressBlockedFor(String address) {
        return failuresPerAddress.blockedFor(address);
    }

    void recordFailure(String address) {
        failuresPerAddress.recordHit(address);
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
