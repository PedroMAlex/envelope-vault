package io.github.pedromalex.vault.domain;

import java.util.List;
import java.util.Optional;

/**
 * Where the audit chain lives (ADR-0004). Locking and appending must run in the transaction of the audited operation,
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

    /** The head as it is now, without locking it: for publishing a checkpoint, never for appending. */
    AuditChainHead currentHead();

    /**
     * The entries after sequence {@code after}, oldest first, at most {@code limit} of them. Takes no lock: an
     * entry becomes visible only once the head has moved past it, so this never sees a gap that is not in
     * the table.
     *
     * @throws UnreadableAuditEntryException if a row among them no longer forms an entry
     */
    List<AuditEntry> findOldestFirst(long after, int limit);

    /**
     * The entries that match the filter, newest first, at most {@code limit} of them, and only those older
     * than {@code before} when it is given. Takes no lock.
     */
    List<AuditEntry> findNewestFirst(AuditFilter filter, Optional<Long> before, int limit);
}
