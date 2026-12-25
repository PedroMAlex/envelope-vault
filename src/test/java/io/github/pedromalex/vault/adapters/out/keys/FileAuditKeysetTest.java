package io.github.pedromalex.vault.adapters.out.keys;

import static io.github.pedromalex.vault.support.TestKeysets.newAuditKeysetJson;
import static io.github.pedromalex.vault.support.TestKeysets.newKeysetJson;
import static io.github.pedromalex.vault.support.TestKeysets.newMasterKeysetJson;
import static io.github.pedromalex.vault.support.TestKeysets.writeFile;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.google.crypto.tink.mac.PredefinedMacParameters;
import io.github.pedromalex.vault.domain.AuditKeyset;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

/** ADR-0004: the audit keyset follows the master keyset's rules, and any problem stops the startup. */
class FileAuditKeysetTest {

    @TempDir
    Path dir;

    @Test
    void loadsAValidKeysetMaskedWhenPrinted() {
        String json = newAuditKeysetJson();

        AuditKeyset keyset = FileAuditKeyset.load(writeFile(dir, json, "r--------").toString());

        assertThat(new String(keyset.material().reveal(), UTF_8)).isEqualTo(json);
        assertThat(keyset.toString()).doesNotContain("keyValue").contains("SensitiveValue[***]");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void refusesToStartWithoutThePathVariable(String path) {
        assertThatThrownBy(() -> FileAuditKeyset.load(path))
                .isInstanceOf(InvalidAuditKeysetException.class)
                .hasMessageContaining("VAULT_AUDIT_KEYSET_PATH");
    }

    @Test
    void refusesToStartWhenTheFileDoesNotExist() {
        Path missing = dir.resolve("missing.json");

        assertThatThrownBy(() -> FileAuditKeyset.load(missing.toString()))
                .isInstanceOf(InvalidAuditKeysetException.class)
                .hasMessageContaining("does not exist");
    }

    @ParameterizedTest
    @ValueSource(strings = {"rw-------", "r--r-----", "r--r--r--"})
    void refusesToStartWhenPermissionsAreWiderThan0400(String permissions) {
        Path file = writeFile(dir, newAuditKeysetJson(), permissions);

        assertThatThrownBy(() -> FileAuditKeyset.load(file.toString()))
                .isInstanceOf(InvalidAuditKeysetException.class)
                .hasMessageContaining("0400");
    }

    @Test
    void refusesToStartWhenTheContentIsNotAKeyset() {
        Path file = writeFile(dir, "{\"looks\": \"like-a-secret-value\"}", "r--------");

        assertThatThrownBy(() -> FileAuditKeyset.load(file.toString()))
                .isInstanceOf(InvalidAuditKeysetException.class)
                .hasMessageContaining("not a valid Tink keyset")
                .hasMessageNotContaining("like-a-secret-value");
    }

    @Test
    void refusesTheMasterKeysetInPlaceOfTheAuditOne() {
        Path file = writeFile(dir, newMasterKeysetJson(), "r--------");

        assertThatThrownBy(() -> FileAuditKeyset.load(file.toString()))
                .isInstanceOf(InvalidAuditKeysetException.class)
                .hasMessageContaining("HMAC_SHA256");
    }

    @Test
    void refusesAShorterTagThan256Bits() {
        Path file = writeFile(dir, newKeysetJson(PredefinedMacParameters.HMAC_SHA256_128BITTAG), "r--------");

        assertThatThrownBy(() -> FileAuditKeyset.load(file.toString()))
                .isInstanceOf(InvalidAuditKeysetException.class)
                .hasMessageContaining("256-bit");
    }
}
