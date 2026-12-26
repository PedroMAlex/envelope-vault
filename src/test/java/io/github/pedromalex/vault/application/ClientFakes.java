package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.ApiKeyHash;
import io.github.pedromalex.vault.domain.BootstrapRefusedException;
import io.github.pedromalex.vault.domain.BootstrapToken;
import io.github.pedromalex.vault.domain.Client;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientNameTakenException;
import io.github.pedromalex.vault.domain.ClientNotFoundException;
import io.github.pedromalex.vault.domain.ClientPolicies;
import io.github.pedromalex.vault.domain.ClientRepository;
import io.github.pedromalex.vault.domain.ClientSummary;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.PolicyRepository;
import io.github.pedromalex.vault.domain.SensitiveValue;
import java.time.Instant;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

final class ClientFakes {

    private ClientFakes() {
    }

    static final class Repository implements ClientRepository {

        final Map<ClientName, Client> clients = new LinkedHashMap<>();
        final Set<ClientId> revoked = new HashSet<>();
        /** The policies of each client, kept here so a listing can join them as the database does. */
        final Map<ClientId, Set<PathPolicy>> granted = new HashMap<>();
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
        public Optional<Client> findActiveById(ClientId id) {
            return clients.values().stream()
                    .filter(client -> client.id().equals(id) && !revoked.contains(id))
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

        @Override
        public List<ClientSummary> findAll() {
            Instant now = Fakes.fixedClock().instant();
            return clients.values().stream()
                    .sorted(Comparator.comparing(client -> client.name().value()))
                    .map(client -> new ClientSummary(client.id(), client.name(), client.scope(),
                            new ClientPolicies(granted.getOrDefault(client.id(), Set.of())),
                            revoked.contains(client.id()) ? Optional.of(now) : Optional.empty(), now))
                    .toList();
        }
    }

    static final class Policies implements PolicyRepository {

        private final Repository clients;
        final Map<ClientId, Set<PathPolicy>> granted;

        Policies(Repository clients) {
            this.clients = clients;
            this.granted = clients.granted;
        }

        @Override
        public void grant(ClientId client, PathPolicy policy) {
            if (clients.clients.values().stream().noneMatch(existing -> existing.id().equals(client))) {
                throw new ClientNotFoundException();
            }
            granted.computeIfAbsent(client, id -> new HashSet<>()).add(policy);
        }

        @Override
        public boolean remove(ClientId client, PathPolicy policy) {
            return granted.getOrDefault(client, Set.of()).contains(policy) && granted.get(client).remove(policy);
        }

        @Override
        public ClientPolicies findByClient(ClientId client) {
            return new ClientPolicies(granted.getOrDefault(client, Set.of()));
        }
    }

    static BootstrapToken token(String value) {
        return () -> Optional.ofNullable(value).map(SensitiveValue::ofUtf8);
    }
}
