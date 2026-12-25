package io.github.pedromalex.vault.domain;

import java.util.List;

/**
 * Keeps the KEK keys on their way out of the keyset (ADR-0002). Callers hold the lock of the latest rotation, so a
 * start and the worker never change them at the same time.
 */
public interface RetiredMasterKeyRepository {

    /** Every retired key, in key id order, destroyed ones included: they are the history an admin reads. */
    List<RetiredMasterKey> findAll();

    /** Adds the key or replaces what is kept for it. */
    void save(RetiredMasterKey key);

    /** Forgets the key: the operator made it the primary again before it was destroyed. */
    void delete(int keyId);
}
