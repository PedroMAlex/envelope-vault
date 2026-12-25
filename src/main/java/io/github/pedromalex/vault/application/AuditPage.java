package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AuditEntry;
import java.util.List;
import java.util.Optional;

/**
 * One page of the audit trail, newest first.
 *
 * @param nextBefore the cursor for the next, older page; absent on the last page
 */
public record AuditPage(List<AuditEntry> entries, Optional<Long> nextBefore) {

    public AuditPage {
        entries = List.copyOf(entries);
    }
}
