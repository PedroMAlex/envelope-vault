/**
 * Implementations of {@code MasterKeyProvider} and of the audit key provider, loading Tink keysets
 * from files outside the database (ADR-0002).
 *
 * <p>One of only two packages allowed to use Tink (ADR-0003, rule 6).
 */
package io.github.pedromalex.vault.adapters.out.keys;
