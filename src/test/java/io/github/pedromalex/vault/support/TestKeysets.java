package io.github.pedromalex.vault.support;

import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.Parameters;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.aead.PredefinedAeadParameters;
import com.google.crypto.tink.mac.MacConfig;
import com.google.crypto.tink.mac.PredefinedMacParameters;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;

/** Generates fresh keysets at test time, so no key material is ever committed (AGENTS.md). */
public final class TestKeysets {

    static {
        try {
            AeadConfig.register();
            MacConfig.register();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private TestKeysets() {
    }

    /** A new AES256_GCM keyset, as Tink cleartext JSON. */
    public static String newMasterKeysetJson() {
        return newKeysetJson(PredefinedAeadParameters.AES256_GCM);
    }

    /** A new single-key keyset for the given parameters, as Tink cleartext JSON. */
    public static String newKeysetJson(Parameters parameters) {
        try {
            KeysetHandle handle = KeysetHandle.newBuilder()
                    .addEntry(KeysetHandle.generateEntryFromParameters(parameters).withRandomId().makePrimary())
                    .build();
            return TinkJsonProtoKeysetFormat.serializeKeyset(
                    handle, RegistryConfiguration.get(), InsecureSecretKeyAccess.get());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * The keyset with one more AES256_GCM key, promoted to primary, as Tink cleartext JSON: what the operator does
     * before a routine rotation (ADR-0002). The old keys stay enabled, so what they wrapped still unwraps.
     */
    public static String withNewPrimary(String keysetJson) {
        try {
            KeysetHandle current = TinkJsonProtoKeysetFormat.parseKeyset(keysetJson, RegistryConfiguration.get(),
                    InsecureSecretKeyAccess.get());
            KeysetHandle rotated = KeysetHandle.newBuilder(current)
                    .addEntry(KeysetHandle.generateEntryFromParameters(PredefinedAeadParameters.AES256_GCM)
                            .withRandomId()
                            .makePrimary())
                    .build();
            return TinkJsonProtoKeysetFormat.serializeKeyset(rotated, RegistryConfiguration.get(),
                    InsecureSecretKeyAccess.get());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * The keyset without the given key, as Tink cleartext JSON: what the operator's script leaves once a retired key
     * may be destroyed (ADR-0002).
     */
    public static String without(String keysetJson, int keyId) {
        try {
            KeysetHandle current = TinkJsonProtoKeysetFormat.parseKeyset(keysetJson, RegistryConfiguration.get(),
                    InsecureSecretKeyAccess.get());
            KeysetHandle.Builder builder = KeysetHandle.newBuilder(current);
            for (int i = current.size() - 1; i >= 0; i--) {
                if (current.getAt(i).getId() == keyId) {
                    builder.deleteAt(i);
                }
            }
            return TinkJsonProtoKeysetFormat.serializeKeyset(builder.build(), RegistryConfiguration.get(),
                    InsecureSecretKeyAccess.get());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Writes the content to a new file in the directory with the given POSIX permissions, e.g. "r--------". */
    public static Path writeFile(Path directory, String content, String permissions) {
        try {
            Path file = Files.createTempFile(directory, "keyset", ".json");
            Files.writeString(file, content, StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(permissions));
            return file;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** A new HMAC_SHA256 keyset with 256-bit tags, as Tink cleartext JSON: what the audit trail uses. */
    public static String newAuditKeysetJson() {
        return newKeysetJson(PredefinedMacParameters.HMAC_SHA256_256BITTAG);
    }

    /** A valid audit keyset file with permission 0400. */
    public static Path writeAuditKeyset(Path directory, String json) {
        return writeFile(directory, json, "r--------");
    }

    /** A valid master keyset file with permission 0400. */
    public static Path writeMasterKeyset(Path directory) {
        return writeFile(directory, newMasterKeysetJson(), "r--------");
    }
}
