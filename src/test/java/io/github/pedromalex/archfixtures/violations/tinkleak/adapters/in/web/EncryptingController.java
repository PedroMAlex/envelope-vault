package io.github.pedromalex.archfixtures.violations.tinkleak.adapters.in.web;

import com.google.crypto.tink.TinkStandIn;

/** Breaks rule 6: Tink used outside the crypto and keys adapters. */
public class EncryptingController {

    private final TinkStandIn aead = new TinkStandIn();

    public byte[] encrypt(byte[] value) {
        return aead.encrypt(value, new byte[0]);
    }
}
