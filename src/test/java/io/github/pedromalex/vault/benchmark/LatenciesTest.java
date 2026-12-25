package io.github.pedromalex.vault.benchmark;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.stream.LongStream;
import org.junit.jupiter.api.Test;

class LatenciesTest {

    /** 1 ms, 2 ms, … 100 ms in shuffled order: nearest rank gives exactly the 50th and the 99th. */
    @Test
    void percentilesUseTheNearestRank() {
        long[] samples = LongStream.rangeClosed(1, 100).map(i -> ((i * 37) % 100 + 1) * 1_000_000).toArray();

        Latencies latencies = Latencies.of(samples);

        assertThat(latencies.p50()).isEqualTo(Duration.ofMillis(50));
        assertThat(latencies.p99()).isEqualTo(Duration.ofMillis(99));
    }

    @Test
    void theMeanAndTheTotalCoverEverySample() {
        Latencies latencies = Latencies.of(new long[] {1_000, 2_000, 6_000});

        assertThat(latencies.mean()).isEqualTo(Duration.ofNanos(3_000));
        assertThat(latencies.total()).isEqualTo(Duration.ofNanos(9_000));
    }

    @Test
    void aSingleSampleIsEveryPercentile() {
        Latencies latencies = Latencies.of(new long[] {42});

        assertThat(latencies.p50()).isEqualTo(Duration.ofNanos(42));
        assertThat(latencies.p99()).isEqualTo(Duration.ofNanos(42));
    }

    @Test
    void theSamplesPassedInAreNotReordered() {
        long[] samples = {3, 1, 2};

        Latencies.of(samples);

        assertThat(samples).containsExactly(3, 1, 2);
    }

    @Test
    void noSamplesIsAnError() {
        assertThatThrownBy(() -> Latencies.of(new long[0])).isInstanceOf(IllegalArgumentException.class);
    }
}
