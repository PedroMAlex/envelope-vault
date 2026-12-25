package io.github.pedromalex.vault.application;

/**
 * Marks a refusal whose audit entry has already been written. Only exceptions with this mark tell the
 * transaction decorators to commit before rethrowing: the entry of a refused attempt must stay in the trail
 * (T6), while any other failure rolls back.
 */
public interface AuditedRefusal {
}
