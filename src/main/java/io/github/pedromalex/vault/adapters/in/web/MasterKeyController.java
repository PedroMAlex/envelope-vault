package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.application.AuthenticatedClient;
import io.github.pedromalex.vault.application.MasterKeyRotationProgress;
import io.github.pedromalex.vault.application.RotateMasterKey;
import io.github.pedromalex.vault.domain.ClientScope;
import io.github.pedromalex.vault.domain.MasterKeyRotation;
import io.github.pedromalex.vault.domain.RetiredMasterKey;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Routine rotation of the master key (T3, ADR-0002). {@code POST /v1/admin/kek/rotate} starts wrapping every data
 * key again with the primary KEK key, which the operator promoted before restarting the vault; the work goes on in
 * the background. {@code GET} on the same route shows how far it got, and where each KEK key the rotations moved
 * away from stands; the operator's script reads it before removing a key from the keyset. Key ids are no secret:
 * every Tink ciphertext carries the id of its key in clear.
 */
@RestController
@RequiresScope(ClientScope.ADMIN)
public class MasterKeyController {

    private final RotateMasterKey rotateMasterKey;

    public MasterKeyController(RotateMasterKey rotateMasterKey) {
        this.rotateMasterKey = rotateMasterKey;
    }

    /**
     * @param status          {@code none} before any rotation, then {@code running} or {@code finished};
     *                        {@code superseded} if the primary changed before it ended and a new start is needed
     * @param remaining       versions whose data key is not wrapped by the primary yet
     * @param versionsByKeyId how many versions each KEK key wraps the data key of
     * @param retiredKeys     the KEK keys on their way out, in key id order, destroyed ones included
     */
    record ProgressResponse(String status, int primaryKeyId, Integer targetKeyId, String startedBy,
            Instant startedAt, Instant finishedAt, long remaining, Map<String, Long> versionsByKeyId,
            List<RetiredKeyResponse> retiredKeys) {
    }

    /**
     * @param stage {@code retiring} while versions still reference it, {@code disabled} during the grace,
     *              {@code destroyable} once the operator may remove it from the keyset, then {@code destroyed}
     */
    record RetiredKeyResponse(int keyId, String stage, Instant disabledAt, Instant destroyableAt,
            Instant destroyedAt) {
    }

    @PostMapping("/v1/admin/kek/rotate")
    @ResponseStatus(HttpStatus.ACCEPTED)
    ProgressResponse start(@RequestAttribute(ApiKeyAuthenticationFilter.CLIENT_ATTRIBUTE) AuthenticatedClient admin) {
        return toResponse(rotateMasterKey.start(admin));
    }

    @GetMapping("/v1/admin/kek/rotate")
    ProgressResponse progress() {
        return toResponse(rotateMasterKey.progress());
    }

    private static ProgressResponse toResponse(MasterKeyRotationProgress progress) {
        Map<String, Long> byKey = new TreeMap<>();
        progress.versionsByKeyId().forEach((keyId, count) -> byKey.put(Integer.toString(keyId), count));
        List<RetiredKeyResponse> retired = progress.retiredKeys().stream()
                .map(key -> toResponse(key, progress.stageOf(key)))
                .toList();
        MasterKeyRotation rotation = progress.rotation().orElse(null);
        if (rotation == null) {
            return new ProgressResponse("none", progress.primaryKeyId(), null, null, null, null, progress.remaining(),
                    byKey, retired);
        }
        return new ProgressResponse(status(rotation, progress.primaryKeyId()), progress.primaryKeyId(),
                rotation.targetKeyId(), rotation.startedBy().toString(), rotation.startedAt(),
                rotation.finishedAt().orElse(null), progress.remaining(), byKey, retired);
    }

    private static RetiredKeyResponse toResponse(RetiredMasterKey key, RetiredMasterKey.Stage stage) {
        return new RetiredKeyResponse(key.keyId(), stage.name().toLowerCase(Locale.ROOT),
                key.disabledAt().orElse(null), key.destroyableAt().orElse(null), key.destroyedAt().orElse(null));
    }

    private static String status(MasterKeyRotation rotation, int primaryKeyId) {
        if (rotation.runningTowards(primaryKeyId)) {
            return "running";
        }
        return rotation.running() ? "superseded" : "finished";
    }
}
