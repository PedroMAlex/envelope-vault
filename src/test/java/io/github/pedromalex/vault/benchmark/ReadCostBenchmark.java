package io.github.pedromalex.vault.benchmark;

import io.github.pedromalex.vault.application.ReadSecret;
import io.github.pedromalex.vault.application.StoreSecret;
import io.github.pedromalex.vault.application.AuthenticatedClient;
import io.github.pedromalex.vault.domain.ApiKeyHash;
import io.github.pedromalex.vault.domain.Client;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientPolicies;
import io.github.pedromalex.vault.domain.ClientScope;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.ValueCipher;
import io.github.pedromalex.vault.support.IntegrationTest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

/**
 * Measures what ADR-0001 left for week 5: the cost of reading a secret, where the master key unwraps the
 * data key and the data key decrypts the value.
 *
 * <p>Runs in-process against the real wiring: PostgreSQL in a container and the Tink adapters, without
 * HTTP, so the numbers isolate the read itself. Two loops: the first times {@link ReadSecret#read} as the
 * API calls it; the second repeats its three steps (fetch, unwrap, decrypt) with a timer around each, which
 * gives the share of the mean time spent on cryptography. The whole measurement repeats {@link #RUNS} times
 * in the same JVM, so the table shows how much the numbers move between runs.
 *
 * <p>Not a {@code *Test} nor a {@code *IT}, so neither Surefire nor Failsafe picks it up in CI. To run it:
 * {@code ./mvnw verify -Dtest=none -Dsurefire.failIfNoSpecifiedTests=false -Dit.test=ReadCostBenchmark}.
 * The table goes to standard output and to {@code target/benchmark/read-cost.md}.
 */
@IntegrationTest
class ReadCostBenchmark {

    /**
     * The policy check runs in memory, before the read; loading the policies happens at authentication, not here.
     * Each read also appends an audit entry, which is part of what a read costs since T6.
     */
    private static final AuthenticatedClient CALLER = new AuthenticatedClient(
            new Client(ClientId.newId(), ClientName.of("benchmark"), ClientScope.CLIENT, new ApiKeyHash(new byte[32])),
            new ClientPolicies(Set.of(PathPolicy.parse("bench/*"))));
    private static final int SECRETS = 100;
    private static final int WARM_UP_READS = 20_000;
    private static final int MEASURED_READS = 20_000;
    private static final int RUNS = 3;
    /** A typical credential, and the largest value the API accepts. */
    private static final List<Integer> VALUE_SIZES = List.of(64, 64 * 1024);

    private final SecureRandom random = new SecureRandom();

    @Autowired
    private StoreSecret storeSecret;

    @Autowired
    private ReadSecret readSecret;

    @Autowired
    private SecretRepository repository;

    @Autowired
    private DataKeyWrapper wrapper;

    @Autowired
    private ValueCipher cipher;

    @Test
    void measuresTheCostOfReadingASecret() throws IOException {
        List<String> rows = new ArrayList<>();
        for (int size : VALUE_SIZES) {
            List<SecretPath> paths = storeSecrets(size);
            measureRead(paths, WARM_UP_READS);
            measureSteps(paths, WARM_UP_READS);
            for (int run = 1; run <= RUNS; run++) {
                Latencies read = measureRead(paths, MEASURED_READS);
                Steps steps = measureSteps(paths, MEASURED_READS);
                rows.add(row(size, run, read, steps));
            }
        }

        String table = report(rows);
        System.out.println(table);
        Path out = Path.of("target", "benchmark", "read-cost.md");
        Files.createDirectories(out.getParent());
        Files.writeString(out, table, StandardCharsets.UTF_8);
    }

    private List<SecretPath> storeSecrets(int size) {
        String root = "bench/" + UUID.randomUUID();
        List<SecretPath> paths = new ArrayList<>();
        for (int i = 0; i < SECRETS; i++) {
            SecretPath path = SecretPath.of(root + "/" + i);
            try (SensitiveValue value = SensitiveValue.of(randomBytes(size))) {
                storeSecret.store(CALLER, path, value);
            }
            paths.add(path);
        }
        return paths;
    }

    private Latencies measureRead(List<SecretPath> paths, int reads) {
        long[] samples = new long[reads];
        for (int i = 0; i < reads; i++) {
            SecretPath path = paths.get(i % paths.size());
            long start = System.nanoTime();
            try (ReadSecret.Revealed revealed = readSecret.read(CALLER, path)) {
                samples[i] = System.nanoTime() - start;
            }
        }
        return Latencies.of(samples);
    }

    /**
     * The same steps as {@link ReadSecret}, timed one by one. Closing the data key wipes it, and that wipe
     * counts as cryptography, as it does inside the timed read.
     */
    private Steps measureSteps(List<SecretPath> paths, int reads) {
        long[] fetch = new long[reads];
        long[] unwrap = new long[reads];
        long[] decrypt = new long[reads];
        for (int i = 0; i < reads; i++) {
            SecretPath path = paths.get(i % paths.size());
            long beforeFetch = System.nanoTime();
            SecretVersion version = repository.findLatest(path).orElseThrow();
            long afterFetch = System.nanoTime();
            long afterUnwrap;
            SensitiveValue value;
            try (DataKey key = wrapper.unwrap(version.wrappedKey(), version.associatedData())) {
                afterUnwrap = System.nanoTime();
                value = cipher.decrypt(key, version.ciphertext(), version.associatedData());
            }
            long afterDecrypt = System.nanoTime();
            value.destroy();
            fetch[i] = afterFetch - beforeFetch;
            unwrap[i] = afterUnwrap - afterFetch;
            decrypt[i] = afterDecrypt - afterUnwrap;
        }
        return new Steps(Latencies.of(fetch), Latencies.of(unwrap), Latencies.of(decrypt));
    }

    private record Steps(Latencies fetch, Latencies unwrap, Latencies decrypt) {

        /** Share of the summed step time spent unwrapping and decrypting. */
        double cryptoShare() {
            long crypto = unwrap.total().toNanos() + decrypt.total().toNanos();
            return (double) crypto / (crypto + fetch.total().toNanos());
        }
    }

    private static String row(int size, int run, Latencies read, Steps steps) {
        return String.format(Locale.ROOT, "| %s | %d | %s | %s | %s | %s | %s | %.1f%% |",
                size < 1024 ? size + " B" : size / 1024 + " KiB", run,
                micros(read.p50()), micros(read.p99()),
                micros(steps.fetch().mean()), micros(steps.unwrap().mean()), micros(steps.decrypt().mean()),
                steps.cryptoShare() * 100);
    }

    private static String report(List<String> rows) {
        StringBuilder table = new StringBuilder()
                .append(String.format(Locale.ROOT,
                        "%d secrets per size, %d warm-up reads, then %d runs of %d measured reads. Times in µs.%n"
                                + "Read p50/p99 time ReadSecret.read; the step means and the crypto share come from the"
                                + " step-by-step loop.%n%n",
                        SECRETS, WARM_UP_READS, RUNS, MEASURED_READS))
                .append("| Value | Run | Read p50 | Read p99 | Fetch mean | Unwrap mean | Decrypt mean | Crypto share of mean |\n")
                .append("|---|---|---|---|---|---|---|---|\n");
        rows.forEach(row -> table.append(row).append('\n'));
        return table.toString();
    }

    private static String micros(Duration duration) {
        return String.format(Locale.ROOT, "%.1f", duration.toNanos() / 1_000.0);
    }

    private byte[] randomBytes(int size) {
        byte[] bytes = new byte[size];
        random.nextBytes(bytes);
        return bytes;
    }
}
