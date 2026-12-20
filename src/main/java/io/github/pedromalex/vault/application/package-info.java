/**
 * Use cases: one class per operation the vault offers (create, read and rotate secrets, register
 * clients, verify the audit chain, and so on). Each use case orchestrates domain objects through
 * domain ports.
 *
 * <p>Depends only on {@code domain} (ADR-0003, rule 2). Transactions are applied from {@code config},
 * so this layer never sees Spring.
 */
package io.github.pedromalex.vault.application;
