package io.github.pedromalex.vault.domain;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Pattern;

/**
 * A client credential: {@code evk_} followed by 32 random bytes in base64url (threat T5).
 *
 * <p>With 256 random bits nobody can guess a key, so a plain SHA-256 is enough to store it: a slow
 * password hash only helps against low-entropy secrets chosen by people. The prefix lets secret
 * scanners recognise a leaked key. The vault keeps only {@link #hash()}; the key itself is shown once.
 */
public final class ApiKey {

    private static final String PREFIX = "evk_";
    private static final int RANDOM_BYTES = 32;
    private static final Pattern FORMAT = Pattern.compile("evk_[A-Za-z0-9_-]{43}");

    private final SensitiveValue value;

    private ApiKey(SensitiveValue value) {
        this.value = value;
    }

    public static ApiKey generate(SecureRandom random) {
        byte[] bytes = new byte[RANDOM_BYTES];
        random.nextBytes(bytes);
        try {
            return new ApiKey(SensitiveValue.ofUtf8(PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)));
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /** @throws InvalidApiKeyException if the text does not have the shape of a key */
    public static ApiKey parse(String presented) {
        if (presented == null || !FORMAT.matcher(presented).matches()) {
            throw new InvalidApiKeyException();
        }
        return new ApiKey(SensitiveValue.ofUtf8(presented));
    }

    /** The key in clear. Only for the single response that hands a new key to its owner. */
    public SensitiveValue value() {
        return value;
    }

    public ApiKeyHash hash() {
        byte[] text = value.reveal();
        try {
            return new ApiKeyHash(MessageDigest.getInstance("SHA-256").digest(text));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("every Java runtime provides SHA-256", e);
        } finally {
            Arrays.fill(text, (byte) 0);
        }
    }

    @Override
    public String toString() {
        return "ApiKey[evk_***]";
    }
}
