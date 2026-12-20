package io.github.pedromalex.vault.adapters.out.keys;

import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeyStatus;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.aead.PredefinedAeadParameters;
import io.github.pedromalex.vault.domain.MasterKeyProvider;
import io.github.pedromalex.vault.domain.MasterKeyset;
import io.github.pedromalex.vault.domain.SensitiveValue;
import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.NoSuchFileException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Loads the master keyset from the file named by {@code VAULT_MASTER_KEYSET_PATH} (ADR-0002).
 *
 * <p>Everything is checked once, when the vault starts, and any problem stops the startup: a vault
 * that cannot protect secrets must not accept requests. The file must be readable by its owner only
 * ({@code 0400}). The vault never writes it: an operator creates and rotates keysets with a script
 * and restarts the vault, so the application never holds write access to the KEK.
 */
public final class FileMasterKeyProvider implements MasterKeyProvider {

    static final String PATH_VARIABLE = "VAULT_MASTER_KEYSET_PATH";

    private static final Set<PosixFilePermission> OWNER_READ_ONLY = Set.of(PosixFilePermission.OWNER_READ);

    private final MasterKeyset keyset;

    private FileMasterKeyProvider(MasterKeyset keyset) {
        this.keyset = keyset;
    }

    /**
     * Reads and validates the keyset.
     *
     * @throws InvalidMasterKeysetException if the path is not set, the file is missing or readable by
     *                                      others, or the content is not an AEAD keyset
     */
    public static FileMasterKeyProvider load(String path) {
        if (path == null || path.isBlank()) {
            throw new InvalidMasterKeysetException(PATH_VARIABLE + " is not set; it must point to the master keyset file");
        }
        Path file = Path.of(path.strip());
        requireOwnerReadOnly(file);
        byte[] content = read(file);
        try {
            return new FileMasterKeyProvider(parse(file, content));
        } finally {
            Arrays.fill(content, (byte) 0);
        }
    }

    @Override
    public MasterKeyset current() {
        return keyset;
    }

    private static void requireOwnerReadOnly(Path file) {
        Set<PosixFilePermission> permissions;
        try {
            permissions = Files.getPosixFilePermissions(file);
        } catch (NoSuchFileException e) {
            throw new InvalidMasterKeysetException("master keyset file " + file + " does not exist", e);
        } catch (AccessDeniedException e) {
            throw new InvalidMasterKeysetException(
                    "cannot read master keyset file " + file + ": access denied to the file or its directory", e);
        } catch (UnsupportedOperationException e) {
            throw new InvalidMasterKeysetException(
                    "cannot check the permissions of " + file + ": the file system has no POSIX permissions", e);
        } catch (IOException e) {
            throw new InvalidMasterKeysetException("cannot read the permissions of " + file, e);
        }
        if (!permissions.equals(OWNER_READ_ONLY)) {
            throw new InvalidMasterKeysetException("master keyset file " + file + " must have permission 0400 (r--------), but has "
                    + PosixFilePermissions.toString(permissions));
        }
    }

    private static byte[] read(Path file) {
        try {
            return Files.readAllBytes(file);
        } catch (IOException e) {
            throw new InvalidMasterKeysetException("cannot read master keyset file " + file, e);
        }
    }

    private static MasterKeyset parse(Path file, byte[] content) {
        KeysetHandle handle;
        try {
            AeadConfig.register();
            // Tink parses JSON from a String, which cannot be wiped; it lives only during startup.
            handle = TinkJsonProtoKeysetFormat.parseKeyset(new String(content, StandardCharsets.UTF_8),
                    RegistryConfiguration.get(), InsecureSecretKeyAccess.get());
        } catch (GeneralSecurityException | RuntimeException e) {
            // The cause is dropped on purpose: parser messages may quote the content.
            throw new InvalidMasterKeysetException("master keyset file " + file + " is not a valid Tink keyset");
        }
        // Only enabled keys can unwrap; disabled ones are on their way out during a rotation (ADR-0002).
        Set<Integer> keyIds = new HashSet<>();
        for (int i = 0; i < handle.size(); i++) {
            KeysetHandle.Entry entry = handle.getAt(i);
            if (!entry.getStatus().equals(KeyStatus.ENABLED)) {
                continue;
            }
            if (!entry.getKey().getParameters().equals(PredefinedAeadParameters.AES256_GCM)) {
                throw new InvalidMasterKeysetException("master keyset file " + file
                        + " must hold only AES256_GCM AEAD keys (ADR-0001), but key " + entry.getId() + " is "
                        + entry.getKey().getParameters());
            }
            keyIds.add(entry.getId());
        }
        return new MasterKeyset(SensitiveValue.of(content), handle.getPrimary().getId(), keyIds);
    }
}
