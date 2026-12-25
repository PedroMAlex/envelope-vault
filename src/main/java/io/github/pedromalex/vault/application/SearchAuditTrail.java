package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AuditChainRepository;
import io.github.pedromalex.vault.domain.AuditEntry;
import io.github.pedromalex.vault.domain.AuditFilter;
import java.util.List;
import java.util.Optional;

/**
 * Lets an admin read the audit trail (T6), newest first. The cursor is a sequence number, so a page does not
 * shift when new entries arrive while someone is paging. Entries hold no secret value and no API key by
 * construction, so nothing has to be filtered out of them.
 */
public class SearchAuditTrail {

    public static final int MAX_PAGE_SIZE = 500;

    private final AuditChainRepository chain;

    public SearchAuditTrail(AuditChainRepository chain) {
        this.chain = chain;
    }

    /** @throws IllegalArgumentException if the page size is below 1 or above {@link #MAX_PAGE_SIZE} */
    public AuditPage search(AuditFilter filter, Optional<Long> before, int pageSize) {
        if (pageSize < 1 || pageSize > MAX_PAGE_SIZE) {
            throw new IllegalArgumentException("the page size must be between 1 and " + MAX_PAGE_SIZE);
        }
        // One entry more than the page tells whether an older page exists, without counting.
        List<AuditEntry> found = chain.findNewestFirst(filter, before, pageSize + 1);
        if (found.size() <= pageSize) {
            return new AuditPage(found, Optional.empty());
        }
        List<AuditEntry> page = found.subList(0, pageSize);
        return new AuditPage(page, Optional.of(page.getLast().sequence()));
    }
}
