package io.github.pedromalex.vault.domain;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayOutputStream;
import java.io.NotSerializableException;
import java.io.ObjectOutputStream;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.SimpleFormatter;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class SensitiveValueTest {

    // Clearly fake on purpose: a realistic provider key here would trip secret scanners.
    private static final String SECRET = "not-a-real-secret-but-long-enough-to-notice";

    @Nested
    class NeverRevealsItselfByAccident {

        @Test
        void toStringIsAFixedMask() {
            assertThat(SensitiveValue.ofUtf8(SECRET).toString()).isEqualTo("SensitiveValue[***]");
        }

        @Test
        void maskDoesNotDependOnTheLength() {
            assertThat(SensitiveValue.ofUtf8("a").toString())
                    .isEqualTo(SensitiveValue.ofUtf8(SECRET.repeat(50)).toString());
        }

        @Test
        void formattedLogMessagesShowOnlyTheMask() {
            SensitiveValue value = SensitiveValue.ofUtf8(SECRET);
            LogRecord record = new LogRecord(Level.INFO, "storing {0}");
            record.setParameters(new Object[] {value});

            String logged = new SimpleFormatter().formatMessage(record)
                    + String.format(" %s", value)
                    + " " + value;

            assertThat(logged).doesNotContain(SECRET).contains("SensitiveValue[***]");
        }

        @Test
        void exceptionMessagesShowOnlyTheMask() {
            SensitiveValue value = SensitiveValue.ofUtf8(SECRET);

            Exception failure = new IllegalStateException("could not encrypt " + value);

            assertThat(failure.getMessage()).doesNotContain(SECRET);
        }

        @Test
        void jsonSerializationNeverWritesTheValue() {
            SensitiveValue value = SensitiveValue.ofUtf8(SECRET);
            JsonMapper json = JsonMapper.builder().build();

            // Refusing to serialize is as good as writing a mask, as long as the error does not leak either.
            String written;
            try {
                written = json.writeValueAsString(value);
            } catch (RuntimeException refused) {
                written = String.valueOf(refused.getMessage());
            }
            assertThat(written).doesNotContain(SECRET);
        }

        @Test
        void javaSerializationIsRefused() {
            SensitiveValue value = SensitiveValue.ofUtf8(SECRET);

            assertThatThrownBy(() -> new ObjectOutputStream(new ByteArrayOutputStream()).writeObject(value))
                    .isInstanceOf(NotSerializableException.class);
        }
    }

    @Nested
    class RevealsOnlyOnPurpose {

        @Test
        void revealReturnsTheOriginalBytes() {
            assertThat(SensitiveValue.ofUtf8(SECRET).reveal()).isEqualTo(SECRET.getBytes(UTF_8));
        }

        @Test
        void changingTheInputArrayDoesNotChangeTheValue() {
            byte[] input = SECRET.getBytes(UTF_8);
            SensitiveValue value = SensitiveValue.of(input);

            input[0] = 'X';

            assertThat(value.reveal()).isEqualTo(SECRET.getBytes(UTF_8));
        }

        @Test
        void changingTheRevealedArrayDoesNotChangeTheValue() {
            SensitiveValue value = SensitiveValue.ofUtf8(SECRET);

            value.reveal()[0] = 'X';

            assertThat(value.reveal()).isEqualTo(SECRET.getBytes(UTF_8));
        }

        @Test
        void nullIsRejected() {
            assertThatThrownBy(() -> SensitiveValue.of(null)).isInstanceOf(NullPointerException.class);
        }
    }

    @Nested
    class ComparesWithoutLeakingTiming {

        @Test
        void equalValuesAreEqual() {
            assertThat(SensitiveValue.ofUtf8(SECRET)).isEqualTo(SensitiveValue.ofUtf8(SECRET));
        }

        @Test
        void differentValuesAreNotEqual() {
            assertThat(SensitiveValue.ofUtf8(SECRET)).isNotEqualTo(SensitiveValue.ofUtf8(SECRET + "x"));
        }

        @Test
        void hashCodeDoesNotDependOnTheValue() {
            assertThat(SensitiveValue.ofUtf8("a").hashCode()).isEqualTo(SensitiveValue.ofUtf8(SECRET).hashCode());
        }
    }

    @Nested
    class CanBeWipedAfterUse {

        @Test
        void destroyedValueCannotBeRevealed() {
            SensitiveValue value = SensitiveValue.ofUtf8(SECRET);

            value.destroy();

            assertThat(value.isDestroyed()).isTrue();
            assertThatThrownBy(value::reveal).isInstanceOf(IllegalStateException.class);
        }

        @Test
        void closingDestroysTheValue() {
            SensitiveValue value = SensitiveValue.ofUtf8(SECRET);

            try (value) {
                assertThat(value.reveal()).isNotEmpty();
            }

            assertThat(value.isDestroyed()).isTrue();
        }

        @Test
        void destroyedValueIsNotEqualToTheOriginal() {
            SensitiveValue destroyed = SensitiveValue.ofUtf8(SECRET);
            destroyed.destroy();

            assertThat(destroyed).isNotEqualTo(SensitiveValue.ofUtf8(SECRET));
        }
    }
}
