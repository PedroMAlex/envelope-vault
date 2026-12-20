package io.github.pedromalex.archfixtures.compliant.adapters.out.crypto;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import io.github.pedromalex.archfixtures.compliant.domain.SecretCipher;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

/** Builds its Tink primitive from domain data, so nothing outside this adapter sees a Tink type. */
public class TinkSecretCipher implements SecretCipher {

    private final Aead aead;

    public TinkSecretCipher(String keysetJson) {
        try {
            this.aead = TinkJsonProtoKeysetFormat
                    .parseKeyset(keysetJson, RegistryConfiguration.get(), InsecureSecretKeyAccess.get())
                    .getPrimitive(RegistryConfiguration.get(), Aead.class);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public byte[] encrypt(byte[] plaintext, String associatedData) {
        try {
            return aead.encrypt(plaintext, associatedData.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
