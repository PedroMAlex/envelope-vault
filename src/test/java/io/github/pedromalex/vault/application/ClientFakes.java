package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.ApiKeyHash;
import io.github.pedromalex.vault.domain.BootstrapRefusedException;
import io.github.pedromalex.vault.domain.BootstrapToken;
import io.github.pedromalex.vault.domain.Client;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientNameTakenException;
import io.github.pedromalex.vault.domain.ClientRepository;
import io.github.pedromalex.vault.domain.SensitiveValue;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

final class ClientFakes {

    private ClientFakes() {
    }

    static final class Repository implements ClientRepository {

        final Map<ClientName, Client> clients = new LinkedHashMap<>();
        final Set<ClientId> revoked = new HashSet<>();
        boolean bootstrapDone;

        @Override
        public void create(Client client) {
            if (clients.putIfAbsent(client.name(), client) != null) {
                throw new ClientNameTakenException();
            }
        }

        @Override
        public void createFirstAdmin(Client admin) {
            if (bootstrapDone) {
                throw new BootstrapRefusedException();
            }
            create(admin);
            bootstrapDone = true;
        }

        @Override
        public Optional<Client> findActiveByKeyHash(ApiKeyHash keyHash) {
            return clients.values().stream()
                    .filter(client -> client.keyHash().equals(keyHash) && !revoked.contains(client.id()))
                    .findFirst();
        }

        @Override
        public boolean revoke(ClientId id) {
            boolean exists = clients.values().stream().anyMatch(client -> client.id().equals(id));
            if (exists) {
                revoked.add(id);
            }
            return exists;
        }
    }

    static BootstrapToken token(String value) {
        return () -> Optional.ofNullable(value).map(SensitiveValue::ofUtf8);
    }
}
