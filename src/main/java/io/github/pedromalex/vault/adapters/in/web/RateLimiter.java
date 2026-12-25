package io.github.pedromalex.vault.adapters.in.web;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Counts attempts per key in fixed windows, in memory (threat T9). Memory is enough because the vault runs as
 * a single instance; a restart forgets the counts, which only gives an attacker one fresh window.
 *
 * <p>A key's window starts with its first attempt and lasts {@code window}. Once a key has {@code limit}
 * attempts in its window, further ones are refused until the window ends. Refused attempts are not counted, so
 * hammering a blocked key neither keeps it blocked longer nor overflows the count. An attempt can be
 * {@linkplain #release released} afterwards, so that only the ones that turn out badly stay counted.
 *
 * <p>Every method holds the limiter's lock for a few map operations. That keeps the check and the count one
 * atomic step, so parallel requests cannot all slip past the limit before any of them is counted.
 *
 * <p>Windows that ended are dropped at most once per window length, so a caller that rotates through many
 * keys (addresses) cannot make the map hold more than one window's worth of them.
 */
class RateLimiter {

    private final int limit;
    private final Duration window;
    private final Clock clock;
    private final Map<String, Window> windows = new HashMap<>();
    private Instant nextSweep;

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
     * Counts one attempt for the key unless its window is already full.
     *
     * @return empty when the attempt was counted, or how long until the key may try again
     */
    synchronized Optional<Duration> tryAcquire(String key) {
        Instant now = clock.instant();
        sweepIfDue(now);
        Window current = windows.get(key);
        if (current == null || current.endedAt(now, window)) {
            current = new Window(now, 0);
        }
        if (current.count() >= limit) {
            return Optional.of(retryAfter(current, now));
        }
        windows.put(key, current.withCount(current.count() + 1));
        return Optional.empty();
    }

    /**
     * Takes back one attempt counted by {@link #tryAcquire} in the key's current window. An attempt from a window
     * that already ended has nothing left to take back.
     */
    synchronized void release(String key) {
        Instant now = clock.instant();
        Window current = windows.get(key);
        if (current == null || current.endedAt(now, window) || current.count() == 0) {
            return;
        }
        windows.put(key, current.withCount(current.count() - 1));
    }

    /** For tests: how many keys are held in memory. */
    synchronized int trackedKeys() {
        return windows.size();
    }

    private void sweepIfDue(Instant now) {
        if (now.isBefore(nextSweep)) {
            return;
        }
        nextSweep = now.plus(window);
        windows.values().removeIf(w -> w.endedAt(now, window));
    }

    /** Whole seconds, rounded up, because that is what {@code Retry-After} carries; never zero. */
    private Duration retryAfter(Window current, Instant now) {
        Duration left = Duration.between(now, current.start().plus(window));
        long seconds = left.getSeconds() + (left.getNano() > 0 ? 1 : 0);
        return Duration.ofSeconds(Math.max(1, seconds));
    }

    private record Window(Instant start, int count) {

        boolean endedAt(Instant now, Duration length) {
            return !now.isBefore(start.plus(length));
        }

        Window withCount(int newCount) {
            return new Window(start, newCount);
        }
    }
}
