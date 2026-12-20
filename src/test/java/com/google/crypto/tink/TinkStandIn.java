package com.google.crypto.tink;

/**
 * Stands in for a Google Tink type so the architecture fixtures can depend on the Tink package
 * before Tink itself is a dependency of the project. Only the package name matters to rule 6.
 */
public final class TinkStandIn {

    public byte[] encrypt(byte[] plaintext, byte[] associatedData) {
        return plaintext.clone();
    }
}
