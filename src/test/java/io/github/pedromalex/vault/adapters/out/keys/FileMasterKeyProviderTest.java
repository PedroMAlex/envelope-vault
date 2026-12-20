package io.github.pedromalex.vault.adapters.out.keys;

import static io.github.pedromalex.vault.support.TestKeysets.newKeysetJson;
import static io.github.pedromalex.vault.support.TestKeysets.newMasterKeysetJson;
import static io.github.pedromalex.vault.support.TestKeysets.writeFile;
import static io.github.pedromalex.vault.support.TestKeysets.writeMasterKeyset;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeyStatus;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.aead.PredefinedAeadParameters;
import com.google.crypto.tink.mac.PredefinedMacParameters;
import io.github.pedromalex.vault.domain.MasterKeyset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class FileMasterKeyProviderTest {

    @TempDir
    Path dir;

    @Test
    void loadsAValidKeysetWithItsKeyIds() {
        String json = newMasterKeysetJson();
        Path file = writeFile(dir, json, "r--------");

        MasterKeyset keyset = FileMasterKeyProvider.load(file.toString()).current();

        assertThat(keyset.keyIds()).containsExactly(keyset.primaryKeyId());
        assertThat(new String(keyset.material().reveal(), UTF_8)).isEqualTo(json);
    }

    @Test
    void reportsTheKeysetMaskedWhenPrinted() {
        MasterKeyset keyset = FileMasterKeyProvider.load(writeMasterKeyset(dir).toString()).current();

        assertThat(keyset.toString()).doesNotContain("keyValue").contains("SensitiveValue[***]");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void refusesToStartWithoutThePathVariable(String path) {
        assertThatThrownBy(() -> FileMasterKeyProvider.load(path))
                .isInstanceOf(InvalidMasterKeysetException.class)
                .hasMessageContaining("VAULT_MASTER_KEYSET_PATH");
    }

    @Test
    void refusesToStartWhenTheFileDoesNotExist() {
        Path missing = dir.resolve("missing.json");

        assertThatThrownBy(() -> FileMasterKeyProvider.load(missing.toString()))
                .isInstanceOf(InvalidMasterKeysetException.class)
                .hasMessageContaining(missing.toString())
                .hasMessageContaining("does not exist");
    }

    @ParameterizedTest
    @ValueSource(strings = {"rw-------", "r--r-----", "r--r--r--", "rw-rw-rw-", "r-x------"})
    void refusesToStartWhenPermissionsAreWiderThan0400(String permissions) {
        Path file = writeFile(dir, newMasterKeysetJson(), permissions);

        assertThatThrownBy(() -> FileMasterKeyProvider.load(file.toString()))
                .isInstanceOf(InvalidMasterKeysetException.class)
                .hasMessageContaining("0400")
                .hasMessageContaining(permissions);
    }

    @Test
    void refusesToStartWhenTheContentIsNotAKeyset() {
        Path file = writeFile(dir, "{\"looks\": \"like-a-secret-value\"}", "r--------");

        assertThatThrownBy(() -> FileMasterKeyProvider.load(file.toString()))
                .isInstanceOf(InvalidMasterKeysetException.class)
                .hasMessageContaining("not a valid Tink keyset")
                .hasMessageNotContaining("like-a-secret-value");
    }

    @Test
    void refusesToStartWhenTheKeysetIsNotForEncryption() {
        Path file = writeFile(dir, newKeysetJson(PredefinedMacParameters.HMAC_SHA256_256BITTAG), "r--------");

        assertThatThrownBy(() -> FileMasterKeyProvider.load(file.toString()))
                .isInstanceOf(InvalidMasterKeysetException.class)
                .hasMessageContaining("AEAD");
    }

    @Test
    void refusesToStartWithAWeakerAeadThanAes256Gcm() {
        Path file = writeFile(dir, newKeysetJson(PredefinedAeadParameters.AES128_GCM), "r--------");

        assertThatThrownBy(() -> FileMasterKeyProvider.load(file.toString()))
                .isInstanceOf(InvalidMasterKeysetException.class)
                .hasMessageContaining("AES256_GCM");
    }

    @Test
    void disabledKeysAreNotOfferedForUnwrapping() throws Exception {
        KeysetHandle handle = KeysetHandle.newBuilder()
                .addEntry(KeysetHandle.generateEntryFromParameters(PredefinedAeadParameters.AES256_GCM)
                        .withRandomId().makePrimary())
                .addEntry(KeysetHandle.generateEntryFromParameters(PredefinedAeadParameters.AES256_GCM)
                        .withRandomId().setStatus(KeyStatus.DISABLED))
                .build();
        String json = TinkJsonProtoKeysetFormat.serializeKeyset(
                handle, RegistryConfiguration.get(), InsecureSecretKeyAccess.get());
        Path file = writeFile(dir, json, "r--------");

        MasterKeyset keyset = FileMasterKeyProvider.load(file.toString()).current();

        assertThat(keyset.keyIds()).containsExactly(handle.getPrimary().getId());
    }

    @Test
    void reportsAnUnreachableFileAsUnreadableNotMissing() throws Exception {
        Path locked = Files.createDirectory(dir.resolve("locked"));
        Path file = writeMasterKeyset(locked);
        Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("---------"));
        try {
            assertThatThrownBy(() -> FileMasterKeyProvider.load(file.toString()))
                    .isInstanceOf(InvalidMasterKeysetException.class)
                    .hasMessageContaining("cannot read")
                    .hasMessageNotContaining("does not exist");
        } finally {
            Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("rwx------"));
        }
    }
}
