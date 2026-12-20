package io.github.pedromalex.archfixtures.compliant.config;

import io.github.pedromalex.archfixtures.compliant.adapters.in.web.SecretController;
import io.github.pedromalex.archfixtures.compliant.adapters.out.crypto.TinkSecretCipher;
import io.github.pedromalex.archfixtures.compliant.application.StoreSecret;

public class Wiring {

    public SecretController secretController(String keysetJson) {
        return new SecretController(new StoreSecret(new TinkSecretCipher(keysetJson)));
    }
}
