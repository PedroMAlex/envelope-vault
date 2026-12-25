package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.MasterKeyIncident;
import io.github.pedromalex.vault.domain.SecretPath;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Where the response to a leaked master key stands, as an admin follows it (ADR-0002).
 *
 * @param incident      the latest incident; empty if none ever started
 * @param primaryKeyId  the KEK key new data keys are wrapped by
 * @param affectedPaths the secret paths the latest incident went through, sorted: their owners must change the
 *                      values at the source, as a value that may have been read counts as leaked
 */
public record MasterKeyIncidentProgress(Optional<MasterKeyIncident> incident, int primaryKeyId,
        List<SecretPath> affectedPaths) {

    public MasterKeyIncidentProgress {
        Objects.requireNonNull(incident, "incident");
        affectedPaths = List.copyOf(affectedPaths);
    }
}
