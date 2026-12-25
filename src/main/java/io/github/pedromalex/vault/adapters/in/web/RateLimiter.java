package io.github.pedromalex.vault.adapters.in.web;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * Counts hits per key in fixed windows, in memory (threat T9). Memory is enough because the vault runs as a
 * single instance; a restart forgets the counts, which only gives an attacker one fresh window.
 *
 * <p>A key's window starts with its first hit and lasts {@code window}. Once a key has {@code limit} hits in
 * its window, it is blocked until the window ends. Refused attempts are not counted, so hammering a blocked
 * key does not keep it blocked forever, nor does it make it wait longer.
 *
 * <p>Windows that ended are dropped at most once per window length, so a caller that rotates through many
 * keys (addresses) cannot make the map grow beyond what fits in one window.
 */
class RateLimiter {

    private final int limit;
    private final Duration window;
    private final Clock clock;
    private final ConcurrentMap<String, Window> windows = new ConcurrentHashMap<>();
    private volatile Instant nextSweep;

    RateLimiter(int limit, Duration window, Clock clock) {
        if (limit < 1) {
            throw new IllegalArgumentException("the limit must be at least 1");
        }
        if (window.isNegative() || window.isZero()) {
            throw new IllegalArgumentException("the window must be positive");
        }
        this.limit = limit;
        this.window = window;
        this.clock = Objects.requireNonNull(clock, "clock");
        this.nextSweep = clock.instant().plus(window);
    }

    /**
     * Counts one hit for the key unless it is already blocked.
     *
     * @return empty when the hit was counted, or how long until the key may try again
     */
    Optional<Duration> tryAcquire(String key) {
        Instant now = now();
        // compute runs the function once, atomically for this key, so the flag says what this call saw.
        boolean[] refused = new boolean[1];
        Window current = windows.compute(key, (k, existing) -> {
            Window live = liveWindow(existing, now);
            refused[0] = live.count() >= limit;
            return refused[0] ? live : live.plusOne();
        });
        return refused[0] ? Optional.of(retryAfter(current, now)) : Optional.empty();
    }

    /** Counts one hit for the key, even if it is already blocked. Used for failures, which are never refused. */
    void recordHit(String key) {
        Instant now = now();
        windows.compute(key, (k, existing) -> {
            Window live = liveWindow(existing, now);
            // Capped so that a key blocked for a whole window cannot overflow the count.
            return live.count() >= limit ? live : live.plusOne();
        });
    }

    /** @return how long until the key may try again, or empty when it is not blocked */
    Optional<Duration> blockedFor(String key) {
        Instant now = now();
        Window current = windows.get(key);
        if (current == null || current.endedAt(now, window) || current.count() < limit) {
            return Optional.empty();
        }
        return Optional.of(retryAfter(current, now));
    }

    /** For tests: how many keys are held in memory. */
    int trackedKeys() {
        return windows.size();
    }

    private Window liveWindow(Window existing, Instant now) {
        return existing == null || existing.endedAt(now, window) ? new Window(now, 0) : existing;
    }

    /** Whole seconds, rounded up, because that is what {@code Retry-After} carries; never zero. */
    private Duration retryAfter(Window current, Instant now) {
        Duration left = Duration.between(now, current.start().plus(window));
        long seconds = left.getSeconds() + (left.getNano() > 0 ? 1 : 0);
        return Duration.ofSeconds(Math.max(1, seconds));
    }

    private Instant now() {
        Instant now = clock.instant();
        if (!now.isBefore(nextSweep)) {
            nextSweep = now.plus(window);
            windows.values().removeIf(w -> w.endedAt(now, window));
        }
        return now;
    }

    private record Window(Instant start, int count) {

        boolean endedAt(Instant now, Duration length) {
            return !now.isBefore(start.plus(length));
        }

        Window plusOne() {
            return new Window(start, count + 1);
        }
    }
}
