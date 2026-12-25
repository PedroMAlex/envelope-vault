package io.github.pedromalex.vault.adapters.out.crypto;

import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.Mac;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.mac.MacConfig;
import io.github.pedromalex.vault.domain.AuditKeyset;
import io.github.pedromalex.vault.domain.AuditMac;
import io.github.pedromalex.vault.domain.AuditMacs;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * HMAC-SHA256 over audit entries with the audit keyset (ADR-0004). Tink prefixes each MAC with the id of the
 * key that made it, so the key can be rotated without losing the ability to check older entries.
 */
public final class TinkAuditMacs implements AuditMacs {

    private final Mac mac;

    public TinkAuditMacs(AuditKeyset keyset) {
        byte[] material = keyset.material().reveal();
        try {
            MacConfig.register();
            // Tink parses JSON from a String, which cannot be wiped; it lives only during startup.
            this.mac = TinkJsonProtoKeysetFormat.parseKeyset(new String(material, StandardCharsets.UTF_8),
                            RegistryConfiguration.get(), InsecureSecretKeyAccess.get())
                    .getPrimitive(RegistryConfiguration.get(), Mac.class);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("cannot use the audit keyset", e);
        } finally {
            Arrays.fill(material, (byte) 0);
        }
    }

    @Override
    public AuditMac compute(byte[] input) {
        try {
            return new AuditMac(mac.computeMac(input));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("cannot compute the audit MAC", e);
        }
    }

    @Override
    public boolean verify(byte[] input, AuditMac candidate) {
        // Tink picks the key by the id in the MAC's prefix, so entries made before a rotation still verify.
        try {
            mac.verifyMac(candidate.bytes(), input);
            return true;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }
}
