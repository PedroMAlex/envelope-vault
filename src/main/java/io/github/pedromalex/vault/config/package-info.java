/**
 * Spring wiring: builds use cases and adapters, and wraps each use case in a transaction so that a
 * secret and its audit entry are written atomically without Spring leaking into {@code application}.
 */
package io.github.pedromalex.vault.config;
