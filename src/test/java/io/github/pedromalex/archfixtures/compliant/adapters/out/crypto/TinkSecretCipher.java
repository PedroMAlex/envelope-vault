package io.github.pedromalex.archfixtures.compliant.adapters.out.crypto;

import com.google.crypto.tink.TinkStandIn;
import io.github.pedromalex.archfixtures.compliant.domain.SecretCipher;
import java.nio.charset.StandardCharsets;

public class TinkSecretCipher implements SecretCipher {

    private final TinkStandIn aead = new TinkStandIn();

    @Override
    public byte[] encrypt(byte[] plaintext, String associatedData) {
        return aead.encrypt(plaintext, associatedData.getBytes(StandardCharsets.UTF_8));
    }
}
