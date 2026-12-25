package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretSummary;
import java.util.List;
import java.util.Optional;

/**
 * Lists secrets by path prefix, matched segment by segment. Shows paths and version numbers only;
 * no value is decrypted. Once policies exist (#18), the listing is limited to the caller's prefixes.
 */
public class ListSecrets {

    private final SecretRepository repository;

    public ListSecrets(SecretRepository repository) {
        this.repository = repository;
    }

    public List<SecretSummary> list(Optional<SecretPath> prefix) {
        return repository.list(prefix);
    }
}
