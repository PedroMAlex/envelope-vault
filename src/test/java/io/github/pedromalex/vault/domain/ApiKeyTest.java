package io.github.pedromalex.vault.domain;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class ApiKeyTest {

    private final SecureRandom random = new SecureRandom();

    @Test
    void isThePrefixFollowedBy32RandomBytesInBase64Url() {
        String key = text(ApiKey.generate(random));

        assertThat(key).matches("evk_[A-Za-z0-9_-]{43}");
    }

    @Test
    void everyKeyIsDifferent() {
        Set<String> keys = new HashSet<>();
        for (int i = 0; i < 1000; i++) {
            keys.add(text(ApiKey.generate(random)));
        }

        assertThat(keys).hasSize(1000);
    }

    @Test
    void theHashIsTheSha256OfTheKeyText() throws Exception {
        ApiKey key = ApiKey.generate(random);

        byte[] expected = MessageDigest.getInstance("SHA-256").digest(text(key).getBytes(UTF_8));

        assertThat(key.hash().bytes()).isEqualTo(expected);
    }

    @Test
    void aPresentedKeyHashesLikeTheIssuedOne() {
        ApiKey issued = ApiKey.generate(random);

        ApiKey presented = ApiKey.parse(text(issued));

        assertThat(presented.hash()).isEqualTo(issued.hash());
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"evk_short", "abc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "evk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+", "evk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
    void malformedKeysAreRejected(String presented) {
        assertThatThrownBy(() -> ApiKey.parse(presented)).isInstanceOf(InvalidApiKeyException.class);
    }

    @Test
    void neverPrintsItself() {
        ApiKey key = ApiKey.generate(random);

        assertThat(key.toString()).doesNotContain(text(key).substring(4)).isEqualTo("ApiKey[evk_***]");
    }

    @Test
    void hashesWithTheSameBytesAreEqual() {
        byte[] bytes = new byte[32];
        bytes[0] = 1;

        assertThat(new ApiKeyHash(bytes)).isEqualTo(new ApiKeyHash(bytes.clone()));
    }

    private static String text(ApiKey key) {
        return new String(key.value().reveal(), UTF_8);
    }
}
