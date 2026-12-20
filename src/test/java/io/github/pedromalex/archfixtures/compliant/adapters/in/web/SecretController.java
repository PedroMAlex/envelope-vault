package io.github.pedromalex.archfixtures.compliant.adapters.in.web;

import io.github.pedromalex.archfixtures.compliant.application.StoreSecret;
import io.github.pedromalex.archfixtures.compliant.domain.SecretValue;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SecretController {

    private final StoreSecret storeSecret;

    public SecretController(StoreSecret storeSecret) {
        this.storeSecret = storeSecret;
    }

    public byte[] put(byte[] body) {
        return storeSecret.store(new SecretValue(body, 1));
    }
}
