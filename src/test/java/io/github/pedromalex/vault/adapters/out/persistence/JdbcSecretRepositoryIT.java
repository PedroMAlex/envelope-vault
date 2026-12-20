package io.github.pedromalex.vault.adapters.out.persistence;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.domain.SecretId;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.VersionConflictException;
import io.github.pedromalex.vault.domain.WrappedDataKey;
import io.github.pedromalex.vault.support.IntegrationTest;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

@IntegrationTest
class JdbcSecretRepositoryIT {

    @Autowired
    private SecretRepository repository;

    /** A DELETE that commits between reading the latest version and adding the next one. */
    @Test
    void addingAVersionToASecretDeletedMeanwhileIsAConflict() {
        SecretPath path = SecretPath.of("it/" + UUID.randomUUID());
        SecretId id = SecretId.newId();
        repository.createFirstVersion(version(id, path, 1));
        repository.delete(path);

        assertThatThrownBy(() -> repository.addVersion(version(id, path, 2), 5))
                .isInstanceOf(VersionConflictException.class);
    }

    private static SecretVersion version(SecretId id, SecretPath path, int number) {
        return new SecretVersion(id, path, number, new byte[] {1}, new WrappedDataKey(new byte[] {2}, 7));
    }
}
