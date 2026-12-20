package io.github.pedromalex.archfixtures.violations.tinkleak.adapters.in.web;

import com.google.crypto.tink.Aead;
import java.security.GeneralSecurityException;

/** Breaks rule 6: Tink used outside the crypto and keys adapters. */
public class EncryptingController {

    private final Aead aead;

    public EncryptingController(Aead aead) {
        this.aead = aead;
    }

    public byte[] encrypt(byte[] value) throws GeneralSecurityException {
        return aead.encrypt(value, new byte[0]);
    }
}
