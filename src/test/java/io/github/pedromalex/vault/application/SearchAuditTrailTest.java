package io.github.pedromalex.vault.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.domain.AuditEntry;
import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditFilter;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.AuditOutcome;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.SecretPath;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** Pages through the trail newest first, with a cursor that stays stable while new entries arrive. */
class SearchAuditTrailTest {

    private final Fakes.AuditChain chain = new Fakes.AuditChain();
    private final AuditTrail audit = Fakes.auditTrail(chain);
    private final SearchAuditTrail search = new SearchAuditTrail(chain);
    private final ClientId client = ClientId.newId();

    @Test
    void pagesGoFromNewestToOldestAndTheLastOneHasNoCursor() {
        for (int i = 0; i < 5; i++) {
            audit.record(AuditEvent.of(client, AuditOperation.LIST, null, null, AuditOutcome.ALLOWED));
        }

        AuditPage first = search.search(AuditFilter.none(), Optional.empty(), 2);
        AuditPage second = search.search(AuditFilter.none(), first.nextBefore(), 2);
        AuditPage third = search.search(AuditFilter.none(), second.nextBefore(), 2);

        assertThat(first.entries()).extracting(AuditEntry::sequence).containsExactly(5L, 4L);
        assertThat(first.nextBefore()).hasValue(4L);
        assertThat(second.entries()).extracting(AuditEntry::sequence).containsExactly(3L, 2L);
        assertThat(third.entries()).extracting(AuditEntry::sequence).containsExactly(1L);
        assertThat(third.nextBefore()).isEmpty();
    }

    @Test
    void aPageThatEndsExactlyAtTheLastEntryHasNoCursor() {
        audit.record(AuditEvent.of(client, AuditOperation.LIST, null, null, AuditOutcome.ALLOWED));
        audit.record(AuditEvent.of(client, AuditOperation.LIST, null, null, AuditOutcome.ALLOWED));

        assertThat(search.search(AuditFilter.none(), Optional.empty(), 2).nextBefore()).isEmpty();
    }

    @Test
    void theFilterIsHandedToTheRepository() {
        audit.record(AuditEvent.of(client, AuditOperation.READ, SecretPath.of("payments/a"), 1, AuditOutcome.ALLOWED));
        audit.record(AuditEvent.of(ClientId.newId(), AuditOperation.READ, SecretPath.of("payments/a"), 1,
                AuditOutcome.ALLOWED));

        AuditPage page = search.search(new AuditFilter(Optional.of(client), Optional.empty(), Optional.empty(),
                Optional.empty()), Optional.empty(), 10);

        assertThat(page.entries()).extracting(entry -> entry.event().client()).containsOnly(client);
    }

    @Test
    void thePageSizeIsBounded() {
        assertThatThrownBy(() -> search.search(AuditFilter.none(), Optional.empty(), 0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> search.search(AuditFilter.none(), Optional.empty(), SearchAuditTrail.MAX_PAGE_SIZE + 1))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
