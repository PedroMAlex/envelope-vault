package io.github.pedromalex.vault.adapters.out.keys;

import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeyStatus;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.mac.MacConfig;
import com.google.crypto.tink.mac.PredefinedMacParameters;
import io.github.pedromalex.vault.domain.AuditKeyset;
import io.github.pedromalex.vault.domain.SensitiveValue;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Loads the audit keyset from the file named by {@code VAULT_AUDIT_KEYSET_PATH} (ADR-0004), with the same
 * rules as the master keyset (ADR-0002): permission {@code 0400}, checked once at startup, and any problem
 * stops the vault. The audit key is separate from the master key, so one leaking does not give away the other.
 */
public final class FileAuditKeyset {

    static final String PATH_VARIABLE = "VAULT_AUDIT_KEYSET_PATH";

    private FileAuditKeyset() {
    }

    /**
     * Reads and validates the keyset.
     *
     * @throws InvalidAuditKeysetException if the path is not set, the file is missing or readable by others,
     *                                     or the content is not a keyset of HMAC-SHA256 keys with 256-bit tags
     */
    public static AuditKeyset load(String path) {
        if (path == null || path.isBlank()) {
            throw new InvalidAuditKeysetException(PATH_VARIABLE + " is not set; it must point to the audit keyset file");
        }
        Path file = Path.of(path.strip());
        byte[] content = OwnerOnlyFile.read(file, "audit keyset file", InvalidAuditKeysetException::new);
        try {
            check(file, content);
            return new AuditKeyset(SensitiveValue.of(content));
        } finally {
            Arrays.fill(content, (byte) 0);
        }
    }

    private static void check(Path file, byte[] content) {
        KeysetHandle handle;
        try {
            MacConfig.register();
            // Tink parses JSON from a String, which cannot be wiped; it lives only during startup.
            handle = TinkJsonProtoKeysetFormat.parseKeyset(new String(content, StandardCharsets.UTF_8),
                    RegistryConfiguration.get(), InsecureSecretKeyAccess.get());
        } catch (GeneralSecurityException | RuntimeException e) {
            // The cause is dropped on purpose: parser messages may quote the content.
            throw new InvalidAuditKeysetException("audit keyset file " + file + " is not a valid Tink keyset");
        }
        for (int i = 0; i < handle.size(); i++) {
            KeysetHandle.Entry entry = handle.getAt(i);
            if (entry.getStatus().equals(KeyStatus.ENABLED)
                    && !entry.getKey().getParameters().equals(PredefinedMacParameters.HMAC_SHA256_256BITTAG)) {
                throw new InvalidAuditKeysetException("audit keyset file " + file
                        + " must hold only HMAC_SHA256 keys with 256-bit tags (ADR-0004), but key " + entry.getId()
                        + " is " + entry.getKey().getParameters());
            }
        }
    }
}
