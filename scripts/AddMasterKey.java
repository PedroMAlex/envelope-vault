import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.aead.PredefinedAeadParameters;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * Adds a new AES256_GCM key to the master keyset file and makes it the primary: the first step of a routine rotation
 * or of the response to a leaked key (T3, ADR-0002). The old keys stay, so what they wrapped still unwraps.
 *
 * <p>The vault never writes the keyset, so the operator runs this, then restarts the vault and starts the rotation or
 * the incident. The new keyset replaces the old file in one atomic move, readable by its owner only (0400).
 *
 * <p>Run through scripts/add-master-key.sh, which builds the classpath.
 */
public class AddMasterKey {

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            fail(2, "usage: AddMasterKey <master-keyset-file>");
        }
        Path file = Path.of(args[0]);
        AeadConfig.register();
        KeysetHandle current = TinkJsonProtoKeysetFormat.parseKeyset(Files.readString(file, StandardCharsets.UTF_8),
                RegistryConfiguration.get(), InsecureSecretKeyAccess.get());
        KeysetHandle rotated = KeysetHandle.newBuilder(current)
                .addEntry(KeysetHandle.generateEntryFromParameters(PredefinedAeadParameters.AES256_GCM)
                        .withRandomId()
                        .makePrimary())
                .build();
        replace(file, TinkJsonProtoKeysetFormat.serializeKeyset(rotated, RegistryConfiguration.get(),
                InsecureSecretKeyAccess.get()));

        System.out.println("Key " + rotated.getPrimary().getId() + " is now the primary of " + file + ", next to "
                + (rotated.size() - 1) + " older key(s). Restart the vault, then start the rotation or the incident.");
    }

    private static void fail(int status, String message) {
        System.err.println(message);
        System.exit(status);
    }

    /** Writes next to the file, owner-only from the first byte, then moves it over the old one in one step. */
    private static void replace(Path file, String json) throws Exception {
        Path directory = file.toAbsolutePath().getParent();
        Path next = Files.createTempFile(directory, ".keyset", ".json",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try {
            Files.writeString(next, json, StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(next, PosixFilePermissions.fromString("r--------"));
            Files.move(next, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(next);
        }
    }
}
