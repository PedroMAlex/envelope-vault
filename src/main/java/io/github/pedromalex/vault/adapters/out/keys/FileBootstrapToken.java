package io.github.pedromalex.vault.adapters.out.keys;

import io.github.pedromalex.vault.domain.BootstrapToken;
import io.github.pedromalex.vault.domain.SensitiveValue;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Optional;

/**
 * The one-time bootstrap token, read from the file named by {@code VAULT_BOOTSTRAP_TOKEN_PATH}.
 * Without the variable the bootstrap is disabled. With it, the file must be 0400 and the token at
 * least 32 characters, or the vault does not start: a weak first credential would be the weakest
 * link of the whole vault.
 */
public final class FileBootstrapToken implements BootstrapToken {

    static final int MIN_LENGTH = 32;

    private final SensitiveValue token;

    private FileBootstrapToken(SensitiveValue token) {
        this.token = token;
    }

    public static FileBootstrapToken load(String path) {
        if (path == null || path.isBlank()) {
            return new FileBootstrapToken(null);
        }
        byte[] content = OwnerOnlyFile.read(
                Path.of(path.strip()), "bootstrap token file", InvalidBootstrapTokenException::new);
        try {
            String text = new String(content, StandardCharsets.UTF_8).strip();
            if (text.length() < MIN_LENGTH) {
                throw new InvalidBootstrapTokenException(
                        "the bootstrap token must have at least " + MIN_LENGTH + " characters", null);
            }
            return new FileBootstrapToken(SensitiveValue.ofUtf8(text));
        } finally {
            Arrays.fill(content, (byte) 0);
        }
    }

    @Override
    public Optional<SensitiveValue> current() {
        return Optional.ofNullable(token);
    }
}
