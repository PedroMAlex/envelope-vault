import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.Parameters;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.aead.PredefinedAeadParameters;
import com.google.crypto.tink.mac.MacConfig;
import com.google.crypto.tink.mac.PredefinedMacParameters;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * Writes a new keyset as Tink cleartext JSON, for local development only: the AES256_GCM master keyset
 * (ADR-0002) or the HMAC_SHA256 audit keyset (ADR-0004).
 * The file is created readable and writable by its owner only, written, then made read-only (0400),
 * so the key material is never readable by anyone else, not even for an instant.
 *
 * <p>Run through scripts/generate-dev-keyset.sh, which builds the classpath.
 */
public class GenerateKeyset {

    public static void main(String[] args) throws Exception {
        if (args.length != 2 || !(args[0].equals("master") || args[0].equals("audit"))) {
            System.err.println("usage: GenerateKeyset <master|audit> <output-file>");
            System.exit(2);
        }
        Path out = Path.of(args[1]);
        AeadConfig.register();
        MacConfig.register();
        Parameters parameters = args[0].equals("master")
                ? PredefinedAeadParameters.AES256_GCM
                : PredefinedMacParameters.HMAC_SHA256_256BITTAG;
        KeysetHandle handle = KeysetHandle.newBuilder()
                .addEntry(KeysetHandle.generateEntryFromParameters(parameters)
                        .withRandomId()
                        .makePrimary())
                .build();
        String json = TinkJsonProtoKeysetFormat.serializeKeyset(
                handle, RegistryConfiguration.get(), InsecureSecretKeyAccess.get());

        Files.createFile(out, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        Files.writeString(out, json, StandardCharsets.UTF_8);
        Files.setPosixFilePermissions(out, PosixFilePermissions.fromString("r--------"));
    }
}
