package io.github.pedromalex.vault.adapters.out.keys;

import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;
import java.util.function.BiFunction;

/**
 * Reads a file that holds key material only if nobody but its owner can read it: permission 0400,
 * as ADR-0002 requires for every key the vault loads. Each caller supplies its own exception, so the
 * startup failure names what was wrong with which file.
 */
final class OwnerOnlyFile {

    private static final Set<PosixFilePermission> OWNER_READ_ONLY = Set.of(PosixFilePermission.OWNER_READ);

    private OwnerOnlyFile() {
    }

    /** The caller owns the returned bytes and should wipe them when done. */
    static byte[] read(Path file, String description, BiFunction<String, Throwable, RuntimeException> failure) {
        Set<PosixFilePermission> permissions;
        try {
            permissions = Files.getPosixFilePermissions(file);
        } catch (NoSuchFileException e) {
            throw failure.apply(description + " " + file + " does not exist", e);
        } catch (AccessDeniedException e) {
            throw failure.apply("cannot read " + description + " " + file + ": access denied to the file or its directory", e);
        } catch (UnsupportedOperationException e) {
            throw failure.apply("cannot check the permissions of " + file + ": the file system has no POSIX permissions", e);
        } catch (IOException e) {
            throw failure.apply("cannot read the permissions of " + file, e);
        }
        if (!permissions.equals(OWNER_READ_ONLY)) {
            throw failure.apply(description + " " + file + " must have permission 0400 (r--------), but has "
                    + PosixFilePermissions.toString(permissions), null);
        }
        try {
            return Files.readAllBytes(file);
        } catch (IOException e) {
            throw failure.apply("cannot read " + description + " " + file, e);
        }
    }
}
