package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.application.AuthenticatedClient;
import io.github.pedromalex.vault.application.MasterKeyIncidentProgress;
import io.github.pedromalex.vault.application.RespondToIncident;
import io.github.pedromalex.vault.domain.ClientScope;
import io.github.pedromalex.vault.domain.MasterKeyIncident;
import io.github.pedromalex.vault.domain.SecretPath;
import java.time.Instant;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Response to a master key that may have leaked (T3, ADR-0002). {@code POST /v1/admin/kek/incident} starts giving
 * every stored version a new data key wrapped by the primary KEK key, which the operator promoted before restarting
 * the vault; the work goes on in the background. {@code GET} on the same route shows how far it got and, once
 * finished, the paths whose owners must change the values at the source. Paths only: no value ever leaves.
 */
@RestController
@RequiresScope(ClientScope.ADMIN)
public class MasterKeyIncidentController {

    private final RespondToIncident respondToIncident;

    public MasterKeyIncidentController(RespondToIncident respondToIncident) {
        this.respondToIncident = respondToIncident;
    }

    /**
     * @param status        {@code none} before any incident, then {@code running} or {@code finished};
     *                      {@code superseded} if the primary changed before it ended and a new start is needed
     * @param skipped       versions that could not be opened and keep their old data key; anything but 0 needs a look
     * @param affectedPaths the paths gone through so far, sorted; complete once the status is {@code finished}
     */
    record ProgressResponse(String status, int primaryKeyId, Integer targetKeyId, String startedBy,
            Instant startedAt, Instant finishedAt, int skipped, List<String> affectedPaths) {
    }

    @PostMapping("/v1/admin/kek/incident")
    @ResponseStatus(HttpStatus.ACCEPTED)
    ProgressResponse start(@RequestAttribute(ApiKeyAuthenticationFilter.CLIENT_ATTRIBUTE) AuthenticatedClient admin) {
        return toResponse(respondToIncident.start(admin));
    }

    @GetMapping("/v1/admin/kek/incident")
    ProgressResponse progress() {
        return toResponse(respondToIncident.progress());
    }

    private static ProgressResponse toResponse(MasterKeyIncidentProgress progress) {
        List<String> paths = progress.affectedPaths().stream().map(SecretPath::value).toList();
        MasterKeyIncident incident = progress.incident().orElse(null);
        if (incident == null) {
            return new ProgressResponse("none", progress.primaryKeyId(), null, null, null, null, 0, paths);
        }
        return new ProgressResponse(status(incident, progress.primaryKeyId()), progress.primaryKeyId(),
                incident.targetKeyId(), incident.startedBy().toString(), incident.startedAt(),
                incident.finishedAt().orElse(null), incident.skipped(), paths);
    }

    private static String status(MasterKeyIncident incident, int primaryKeyId) {
        if (incident.runningTowards(primaryKeyId)) {
            return "running";
        }
        return incident.running() ? "superseded" : "finished";
    }
}
