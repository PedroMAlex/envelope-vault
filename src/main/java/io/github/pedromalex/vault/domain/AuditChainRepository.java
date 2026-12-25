package io.github.pedromalex.vault.domain;

/**
 * Where the audit chain lives (ADR-0004). Both methods must run in the transaction of the audited operation,
 * so that the entry exists if and only if the operation happened.
 */
public interface AuditChainRepository {

    /**
     * Locks the head of the chain until the transaction ends and returns it. Every writer goes through this
     * lock, so two operations can never link to the same entry and fork the chain.
     */
    AuditChainHead lockHead();

    /** Stores the entry and makes it the new head. Only after {@link #lockHead()} in the same transaction. */
    void append(AuditEntry entry);
}
