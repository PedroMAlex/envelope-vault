/**
 * The heart of the vault: secrets and their versions, secret paths, clients, access policies,
 * audit entries, and the ports (interfaces) the domain needs from the outside world.
 *
 * <p>Depends on nothing outside the JDK: no Spring, JPA or Tink types or annotations (ADR-0003, rule 1).
 * That keeps the security rules testable with plain unit tests and makes every infrastructure choice
 * replaceable behind a port.
 */
package io.github.pedromalex.vault.domain;
