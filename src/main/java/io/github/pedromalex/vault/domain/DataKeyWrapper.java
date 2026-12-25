package io.github.pedromalex.vault.domain;

/** Wraps and unwraps data keys with the master key (ADR-0001, ADR-0002). */
public interface DataKeyWrapper {

    /** The KEK key that wraps every new data key. */
    int primaryKeyId();

    WrappedDataKey wrap(DataKey key, AssociatedData associatedData);

    /** @throws SecretIntegrityException if the wrapped key was altered or belongs to another record */
    DataKey unwrap(WrappedDataKey wrapped, AssociatedData associatedData);
}
