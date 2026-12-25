package io.github.pedromalex.vault.adapters.out.keys;

import static io.github.pedromalex.vault.support.TestKeysets.writeFile;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class FileBootstrapTokenTest {

    private static final String TOKEN = "a-long-random-bootstrap-token-only-for-tests";

    @TempDir
    Path dir;

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void withoutThePathTheBootstrapIsDisabled(String path) {
        assertThat(FileBootstrapToken.load(path).current()).isEmpty();
    }

    @Test
    void readsTheTokenIgnoringATrailingNewline() {
        Path file = writeFile(dir, TOKEN + "\n", "r--------");

        assertThat(FileBootstrapToken.load(file.toString()).current())
                .hasValueSatisfying(token -> assertThat(new String(token.reveal(), UTF_8)).isEqualTo(TOKEN));
    }

    @Test
    void refusesToStartWhenTheFileIsReadableByOthers() {
        Path file = writeFile(dir, TOKEN, "r--r--r--");

        assertThatThrownBy(() -> FileBootstrapToken.load(file.toString()))
                .isInstanceOf(InvalidBootstrapTokenException.class)
                .hasMessageContaining("0400");
    }

    @Test
    void refusesToStartWhenTheFileIsMissing() {
        assertThatThrownBy(() -> FileBootstrapToken.load(dir.resolve("missing").toString()))
                .isInstanceOf(InvalidBootstrapTokenException.class)
                .hasMessageContaining("does not exist");
    }

    @Test
    void refusesToStartWithATokenShorterThan32Characters() {
        Path file = writeFile(dir, "short-token", "r--------");

        assertThatThrownBy(() -> FileBootstrapToken.load(file.toString()))
                .isInstanceOf(InvalidBootstrapTokenException.class)
                .hasMessageContaining("32")
                .hasMessageNotContaining("short-token");
    }
}
