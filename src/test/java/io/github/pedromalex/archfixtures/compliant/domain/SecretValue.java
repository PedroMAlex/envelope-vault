package io.github.pedromalex.archfixtures.compliant.domain;

import java.util.Arrays;

public record SecretValue(byte[] bytes, int version) {

    public SecretValue {
        bytes = Arrays.copyOf(bytes, bytes.length);
    }
}
