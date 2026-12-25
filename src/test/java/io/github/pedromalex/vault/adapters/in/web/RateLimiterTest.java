package io.github.pedromalex.vault.adapters.in.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class RateLimiterTest {

    private final MutableClock clock = new MutableClock(Instant.parse("2027-01-04T10:00:00Z"));
    private final RateLimiter limiter = new RateLimiter(3, Duration.ofMinutes(1), clock);

    @Test
    void acquiresUpToTheLimitThenRefusesWithTheTimeLeftInTheWindow() {
        assertThat(limiter.tryAcquire("a")).isEmpty();
        assertThat(limiter.tryAcquire("a")).isEmpty();
        assertThat(limiter.tryAcquire("a")).isEmpty();
        clock.advance(Duration.ofSeconds(20));

        assertThat(limiter.tryAcquire("a")).hasValue(Duration.ofSeconds(40));
    }

    @Test
    void eachKeyHasItsOwnCount() {
        limiter.tryAcquire("a");
        limiter.tryAcquire("a");
        limiter.tryAcquire("a");

        assertThat(limiter.tryAcquire("b")).isEmpty();
        assertThat(limiter.tryAcquire("a")).isPresent();
    }

    @Test
    void aNewWindowStartsTheCountAgain() {
        limiter.tryAcquire("a");
        limiter.tryAcquire("a");
        limiter.tryAcquire("a");
        clock.advance(Duration.ofMinutes(1));

        assertThat(limiter.tryAcquire("a")).isEmpty();
    }

    @Test
    void aReleasedAttemptNoLongerCounts() {
        limiter.tryAcquire("a");
        limiter.tryAcquire("a");
        limiter.tryAcquire("a");
        limiter.release("a");

        assertThat(limiter.tryAcquire("a")).isEmpty();
        assertThat(limiter.tryAcquire("a")).isPresent();
    }

    @Test
    void releasingAKeyWithNothingCountedChangesNothing() {
        limiter.release("a");
        limiter.tryAcquire("b");
        clock.advance(Duration.ofMinutes(1));
        limiter.release("b");

        assertThat(limiter.tryAcquire("a")).isEmpty();
        assertThat(limiter.tryAcquire("a")).isEmpty();
        assertThat(limiter.tryAcquire("a")).isEmpty();
        assertThat(limiter.tryAcquire("a")).isPresent();
    }

    @Test
    void refusedAttemptsDoNotExtendTheWindow() {
        limiter.tryAcquire("a");
        limiter.tryAcquire("a");
        limiter.tryAcquire("a");
        clock.advance(Duration.ofSeconds(59));
        limiter.tryAcquire("a");
        clock.advance(Duration.ofSeconds(1));

        assertThat(limiter.tryAcquire("a")).isEmpty();
    }

    @Test
    void parallelAttemptsNeverGetPastTheLimit() throws Exception {
        RateLimiter shared = new RateLimiter(50, Duration.ofHours(1), clock);
        AtomicInteger acquired = new AtomicInteger();
        try (ExecutorService pool = Executors.newFixedThreadPool(16)) {
            for (int i = 0; i < 1000; i++) {
                pool.submit(() -> shared.tryAcquire("a").ifPresentOrElse(wait -> { }, acquired::incrementAndGet));
            }
        }

        assertThat(acquired).hasValue(50);
    }

    @Test
    void theRetryAfterIsRoundedUpToAWholeSecondAndNeverZero() {
        limiter.tryAcquire("a");
        limiter.tryAcquire("a");
        limiter.tryAcquire("a");
        clock.advance(Duration.ofMillis(59_500));

        assertThat(limiter.tryAcquire("a")).hasValue(Duration.ofSeconds(1));
    }

    @Test
    void expiredWindowsAreForgotten() {
        limiter.tryAcquire("a");
        limiter.tryAcquire("b");
        assertThat(limiter.trackedKeys()).isEqualTo(2);
        clock.advance(Duration.ofMinutes(1));

        limiter.tryAcquire("c");

        assertThat(limiter.trackedKeys()).isEqualTo(1);
    }

    private static final class MutableClock extends Clock {

        private Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }
    }
}
