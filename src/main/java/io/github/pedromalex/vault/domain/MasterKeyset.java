package io.github.pedromalex.vault.domain;

import java.util.Objects;
import java.util.Set;

/**
 * The master key (KEK) as the domain sees it: opaque key material plus the ids of the keys it holds.
 *
 * <p>The ids matter on their own: every wrapped data key records the id of the KEK key that wrapped it,
 * so rotation can tell when an old key is no longer referenced (ADR-0002). The material is only ever
 * read by the crypto adapter.
 *
 * @param material     the serialized keyset; masked whenever printed
 * @param primaryKeyId the key that wraps new data keys
 * @param keyIds       every key available to unwrap, including the primary
 */
public record MasterKeyset(SensitiveValue material, int primaryKeyId, Set<Integer> keyIds) {

    public MasterKeyset {
        Objects.requireNonNull(material, "material");
        keyIds = Set.copyOf(keyIds);
        if (!keyIds.contains(primaryKeyId)) {
            throw new IllegalArgumentException("the primary key must be one of the key ids");
        }
    }
}
