package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.domain.ClientId;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * The console's sessions (ADR-0005, T12), in memory, as the vault runs as a single instance: a restart logs every
 * admin out. The browser holds an opaque random value; this class keeps only its SHA-256, so not even a heap dump
 * hands out a usable session. A session ends after a stretch without use or after an absolute limit, whichever
 * comes first, and at once when closed.
 *
 * <p>Holding only the client's id, not the client, is deliberate: every request finds the client again, so revoking
 * its key ends its sessions on the next request.
 */
@Component
final class ConsoleSessions {

    /** A session just opened: the value for the cookie, given out this once. */
    record Opened(SessionToken token, Instant expiresAt) {
    }

    /** A live session: whose it is and when it ends if nothing else happens. */
    record Session(ClientId client, Instant expiresAt) {
    }

    private record Entry(ClientId client, Instant openedAt, Instant lastUsedAt) {
    }

    private static final int TOKEN_BYTES = 32;

    private final Map<String, Entry> byTokenHash = new ConcurrentHashMap<>();
    private final Clock clock;
    private final SecureRandom random;
    private final Duration idleTimeout;
    private final Duration absoluteTimeout;

    @Autowired
    ConsoleSessions(@Value("${vault.console.session.idle-timeout}") Duration idleTimeout,
            @Value("${vault.console.session.absolute-timeout}") Duration absoluteTimeout) {
        this(Clock.systemUTC(), new SecureRandom(), idleTimeout, absoluteTimeout);
    }

    ConsoleSessions(Clock clock, SecureRandom random, Duration idleTimeout, Duration absoluteTimeout) {
        if (idleTimeout.isNegative() || idleTimeout.isZero() || absoluteTimeout.compareTo(idleTimeout) < 0) {
            throw new IllegalArgumentException("the idle timeout must be positive and no longer than the absolute one");
        }
        this.clock = clock;
        this.random = random;
        this.idleTimeout = idleTimeout;
        this.absoluteTimeout = absoluteTimeout;
    }

    /** Opens a new session; any other session of the same client keeps going, as in another browser. */
    Opened open(ClientId client) {
        Instant now = clock.instant();
        byTokenHash.values().removeIf(entry -> expired(entry, now));
        byte[] bytes = new byte[TOKEN_BYTES];
        random.nextBytes(bytes);
        SessionToken token = new SessionToken(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes));
        Entry entry = new Entry(client, now, now);
        byTokenHash.put(hash(token), entry);
        return new Opened(token, expiresAt(entry));
    }

    /** The session behind the value, counting this as use; empty if there is none or it ended. */
    Optional<Session> touch(SessionToken token) {
        return find(token, true);
    }

    /** Like {@link #touch(SessionToken)}, without counting as use: for reading when the session ends. */
    Optional<Session> peek(SessionToken token) {
        return find(token, false);
    }

    void close(SessionToken token) {
        if (token != null) {
            byTokenHash.remove(hash(token));
        }
    }

    private Optional<Session> find(SessionToken token, boolean use) {
        if (token == null) {
            return Optional.empty();
        }
        Instant now = clock.instant();
        // compute keeps the check and the update of one session atomic against a concurrent request.
        Entry entry = byTokenHash.computeIfPresent(hash(token), (key, found) -> {
            if (expired(found, now)) {
                return null;
            }
            return use ? new Entry(found.client(), found.openedAt(), now) : found;
        });
        return Optional.ofNullable(entry).map(found -> new Session(found.client(), expiresAt(found)));
    }

    private boolean expired(Entry entry, Instant now) {
        return !now.isBefore(expiresAt(entry));
    }

    private Instant expiresAt(Entry entry) {
        Instant idleEnd = entry.lastUsedAt().plus(idleTimeout);
        Instant absoluteEnd = entry.openedAt().plus(absoluteTimeout);
        return idleEnd.isBefore(absoluteEnd) ? idleEnd : absoluteEnd;
    }

    private static String hash(SessionToken token) {
        Objects.requireNonNull(token, "token");
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(token.value().getBytes(StandardCharsets.US_ASCII));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("every JDK has SHA-256", e);
        }
    }
}
