package io.github.pedromalex.vault.domain;

/**
 * Where the master key (KEK) comes from (ADR-0002). The file-based implementation is one adapter;
 * a cloud KMS or an HSM would be another, without touching the domain.
 */
public interface MasterKeyProvider {

    MasterKeyset current();
}
