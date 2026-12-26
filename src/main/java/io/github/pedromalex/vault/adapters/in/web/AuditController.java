package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.application.AuditCheckpoints;
import io.github.pedromalex.vault.application.AuditPage;
import io.github.pedromalex.vault.application.AuditVerification;
import io.github.pedromalex.vault.application.InvalidCheckpointException;
import io.github.pedromalex.vault.application.SearchAuditTrail;
import io.github.pedromalex.vault.domain.AuditChainHead;
import io.github.pedromalex.vault.domain.AuditEntry;
import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditFilter;
import io.github.pedromalex.vault.domain.AuditMac;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientScope;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.SecretPath;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * The audit trail for admins (T6). {@code GET /v1/admin/audit} with the optional filters {@code client} (acted
 * or was acted on), {@code path} (a secret path or policy prefix, segment by segment), {@code from} (inclusive)
 * and {@code to} (exclusive) as ISO-8601 instants, newest first. {@code limit} sets the page size and
 * {@code before} takes the {@code nextBefore} of the previous page.
 *
 * <p>An entry never holds a secret value or an API key, and this response adds nothing beyond the entry.
 * The MACs are left out too: checking the chain is a separate job.
 *
 * <p>{@code POST /v1/audit/verify} is that job (ADR-0004, item 6): it takes a checkpoint copied from the log,
 * {@code {"seq": n, "head": "<mac>"}}, checks the whole chain against it and answers whether it is intact or
 * where it first breaks. It reads the whole chain, so it is for admins only, like the search.
 */
@RestController
@RequiresScope(ClientScope.ADMIN)
public class AuditController {

    static final int DEFAULT_PAGE_SIZE = 50;

    private final SearchAuditTrail searchAuditTrail;
    private final AuditCheckpoints checkpoints;

    public AuditController(SearchAuditTrail searchAuditTrail, AuditCheckpoints checkpoints) {
        this.searchAuditTrail = searchAuditTrail;
        this.checkpoints = checkpoints;
    }

    record VerifyRequest(Long seq, String head) {
    }

    /** {@code checked} counts the entries that held from the first; {@code brokenAt} is absent when all did. */
    record VerifyResponse(boolean intact, long checked, Long brokenAt) {
    }

    record EntryResponse(long sequence, Instant occurredAt, String client, String operation, String path,
            Integer version, String subject, String policy, String outcome) {
    }

    record PageResponse(List<EntryResponse> entries, Long nextBefore) {
    }

    @GetMapping("/v1/admin/audit")
    PageResponse search(
            @RequestParam(name = "client", required = false) String client,
            @RequestParam(name = "path", required = false) String path,
            @RequestParam(name = "from", required = false) String from,
            @RequestParam(name = "to", required = false) String to,
            @RequestParam(name = "before", required = false) String before,
            @RequestParam(name = "limit", required = false) String limit) {
        AuditFilter filter = new AuditFilter(
                Optional.ofNullable(client).map(AuditController::clientId),
                Optional.ofNullable(path).map(SecretPath::of),
                Optional.ofNullable(from).map(raw -> instant("from", raw)),
                Optional.ofNullable(to).map(raw -> instant("to", raw)));
        Optional<Long> cursor = Optional.ofNullable(before).map(raw -> wholeNumber("before", raw, 1, Long.MAX_VALUE));
        int pageSize = DEFAULT_PAGE_SIZE;
        if (limit != null) {
            pageSize = (int) wholeNumber("limit", limit, 1, SearchAuditTrail.MAX_PAGE_SIZE);
        }
        AuditPage page = searchAuditTrail.search(filter, cursor, pageSize);
        return new PageResponse(page.entries().stream().map(AuditController::toResponse).toList(),
                page.nextBefore().orElse(null));
    }

    @PostMapping("/v1/audit/verify")
    VerifyResponse verify(@RequestBody VerifyRequest request) {
        if (request.seq() == null || request.seq() < 0) {
            throw new InvalidRequestException("\"seq\" must be the whole number from a checkpoint line, 0 or more");
        }
        AuditMac head;
        try {
            head = AuditMac.fromHex(request.head() == null ? "" : request.head());
        } catch (IllegalArgumentException e) {
            throw new InvalidRequestException("\"head\" must be the hexadecimal MAC from a checkpoint line");
        }
        AuditVerification result;
        try {
            result = checkpoints.verify(new AuditChainHead(request.seq(), head));
        } catch (InvalidCheckpointException e) {
            throw new InvalidRequestException("a checkpoint at \"seq\" 0 carries the initial MAC, all zeros");
        }
        Long brokenAt = result.brokenAt().isPresent() ? result.brokenAt().getAsLong() : null;
        return new VerifyResponse(result.intact(), result.checked(), brokenAt);
    }

    private static EntryResponse toResponse(AuditEntry entry) {
        AuditEvent event = entry.event();
        // A refused console login whose key matched nobody has no client; the trail names the nil UUID for it.
        String client = event.client().equals(ClientId.UNKNOWN) ? null : event.client().toString();
        return new EntryResponse(entry.sequence(), entry.occurredAt(), client,
                event.operation().name(), event.path().map(SecretPath::value).orElse(null),
                event.version().orElse(null), event.subject().map(ClientId::toString).orElse(null),
                event.policy().map(PathPolicy::toString).orElse(null), event.outcome().name());
    }

    private static ClientId clientId(String raw) {
        try {
            return new ClientId(UUID.fromString(raw));
        } catch (IllegalArgumentException e) {
            throw new InvalidRequestException("\"client\" must be a client id");
        }
    }

    private static Instant instant(String name, String raw) {
        try {
            return Instant.parse(raw);
        } catch (DateTimeParseException e) {
            throw new InvalidRequestException("\"" + name + "\" must be an ISO-8601 instant, e.g. 2027-01-11T10:00:00Z");
        }
    }

    private static long wholeNumber(String name, String raw, long min, long max) {
        try {
            long value = Long.parseLong(raw);
            if (value >= min && value <= max) {
                return value;
            }
        } catch (NumberFormatException e) {
            // falls through to the error below
        }
        throw new InvalidRequestException("\"" + name + "\" must be a whole number from " + min + " to " + max);
    }
}
