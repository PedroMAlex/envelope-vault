package io.github.pedromalex.vault.domain;

import java.util.Set;

/** Wraps and unwraps data keys with the master key (ADR-0001, ADR-0002). */
public interface DataKeyWrapper {

    /** The KEK key that wraps every new data key. */
    int primaryKeyId();

    /** Every KEK key the keyset holds, whatever its status: a key absent here was removed from the keyset. */
    Set<Integer> keyIds();

    /**
     * Stops unwrapping with the key until the vault restarts; the primary can never be disabled. The keyset file
     * stays as it is: the vault never writes it (ADR-0002).
     */
    void disable(int keyId);

    WrappedDataKey wrap(DataKey key, AssociatedData associatedData);

    /** @throws SecretIntegrityException if the wrapped key was altered or belongs to another record */
    DataKey unwrap(WrappedDataKey wrapped, AssociatedData associatedData);
}
