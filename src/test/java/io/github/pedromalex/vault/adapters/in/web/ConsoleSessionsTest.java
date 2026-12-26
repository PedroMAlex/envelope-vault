package io.github.pedromalex.vault.adapters.in.web;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.pedromalex.vault.domain.ClientId;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;

/**
 * T12, ADR-0005: a console session is an opaque random value, ends after 15 minutes without use or 8 hours in any
 * case, and ends at once when closed. Every login makes a new one.
 */
class ConsoleSessionsTest {

    private static final Duration IDLE = Duration.ofMinutes(15);
    private static final Duration ABSOLUTE = Duration.ofHours(8);

    private final MutableClock clock = new MutableClock(Instant.parse("2027-01-04T10:00:00Z"));
    private final ConsoleSessions sessions = new ConsoleSessions(clock, new SecureRandom(), IDLE, ABSOLUTE);
    private final ClientId admin = ClientId.newId();

    @Test
    void aSessionIsA256BitUrlSafeValueAndEveryLoginMakesANewOne() {
        ConsoleSessions.Opened first = sessions.open(admin);
        ConsoleSessions.Opened second = sessions.open(admin);

        assertThat(first.token().value()).matches("[A-Za-z0-9_-]{43}").isNotEqualTo(second.token().value());
        assertThat(first.token().toString()).doesNotContain(first.token().value());
        assertThat(sessions.touch(first.token())).hasValueSatisfying(session ->
                assertThat(session.client()).isEqualTo(admin));
        assertThat(sessions.touch(second.token())).isPresent();
    }

    @Test
    void anUnknownOrMissingValueIsNoSession() {
        sessions.open(admin);

        assertThat(sessions.touch(new SessionToken("not-a-session"))).isEmpty();
        assertThat(sessions.touch(null)).isEmpty();
        assertThat(sessions.peek(null)).isEmpty();
    }

    @Test
    void useKeepsTheSessionAliveAndIdlenessEndsIt() {
        SessionToken token = sessions.open(admin).token();

        clock.advance(IDLE.minusSeconds(1));
        assertThat(sessions.touch(token)).isPresent();
        clock.advance(IDLE.minusSeconds(1));
        assertThat(sessions.touch(token)).isPresent();

        clock.advance(IDLE);
        assertThat(sessions.touch(token)).isEmpty();
    }

    @Test
    void noAmountOfUseKeepsASessionPastTheAbsoluteLimit() {
        SessionToken token = sessions.open(admin).token();

        for (Duration used = Duration.ZERO; used.compareTo(ABSOLUTE.minusMinutes(10)) < 0; used = used.plusMinutes(10)) {
            clock.advance(Duration.ofMinutes(10));
            assertThat(sessions.touch(token)).as("after %s", used).isPresent();
        }
        clock.advance(Duration.ofMinutes(10));

        assertThat(sessions.touch(token)).isEmpty();
    }

    @Test
    void peekingTellsTheExpiryWithoutCountingAsUse() {
        ConsoleSessions.Opened opened = sessions.open(admin);
        assertThat(opened.expiresAt()).isEqualTo(clock.instant().plus(IDLE));

        clock.advance(Duration.ofMinutes(10));
        assertThat(sessions.peek(opened.token())).hasValueSatisfying(session ->
                assertThat(session.expiresAt()).isEqualTo(opened.expiresAt()));

        clock.advance(Duration.ofMinutes(6));
        assertThat(sessions.touch(opened.token())).isEmpty();
    }

    @Test
    void theExpiryIsTheAbsoluteLimitWhenThatComesFirst() {
        SessionToken token = sessions.open(admin).token();
        Instant absoluteEnd = clock.instant().plus(ABSOLUTE);

        for (int i = 0; i < 47; i++) {
            clock.advance(Duration.ofMinutes(10));
            sessions.touch(token);
        }

        assertThat(sessions.peek(token)).hasValueSatisfying(session ->
                assertThat(session.expiresAt()).isEqualTo(absoluteEnd));
    }

    /** T11: the CSRF token is born with the session, stays the same while it lasts and never prints. */
    @Test
    void everySessionHasItsOwnCsrfTokenThatStaysTheSameWhileItLasts() {
        ConsoleSessions.Opened first = sessions.open(admin);
        ConsoleSessions.Opened second = sessions.open(admin);

        assertThat(first.csrfToken().value()).matches("[A-Za-z0-9_-]{43}")
                .isNotEqualTo(first.token().value())
                .isNotEqualTo(second.csrfToken().value());
        assertThat(first.csrfToken().toString()).doesNotContain(first.csrfToken().value());
        assertThat(sessions.touch(first.token())).hasValueSatisfying(session ->
                assertThat(session.csrfToken()).isEqualTo(first.csrfToken()));
        clock.advance(Duration.ofMinutes(5));
        assertThat(sessions.peek(first.token())).hasValueSatisfying(session ->
                assertThat(session.csrfToken()).isEqualTo(first.csrfToken()));
    }

    @Test
    void aClosedSessionIsGoneAtOnce() {
        SessionToken token = sessions.open(admin).token();

        sessions.close(token);

        assertThat(sessions.touch(token)).isEmpty();
        assertThat(sessions.peek(token)).isEmpty();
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
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            throw new UnsupportedOperationException();
        }
    }
}
