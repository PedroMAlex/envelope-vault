package io.github.pedromalex.vault.benchmark;

import java.time.Duration;
import java.util.Arrays;

/** Summary of latency samples in nanoseconds. Percentiles use the nearest-rank method, no interpolation. */
record Latencies(Duration p50, Duration p99, Duration mean, Duration total) {

    static Latencies of(long[] nanos) {
        if (nanos.length == 0) {
            throw new IllegalArgumentException("no samples");
        }
        long[] sorted = nanos.clone();
        Arrays.sort(sorted);
        long total = Arrays.stream(sorted).sum();
        return new Latencies(
                Duration.ofNanos(nearestRank(sorted, 50)),
                Duration.ofNanos(nearestRank(sorted, 99)),
                Duration.ofNanos(total / sorted.length),
                Duration.ofNanos(total));
    }

    /** The smallest sample with at least {@code percent}% of the samples at or below it. */
    private static long nearestRank(long[] sorted, int percent) {
        int rank = (int) Math.ceil(percent / 100.0 * sorted.length);
        return sorted[Math.max(rank, 1) - 1];
    }
}
