package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.BootstrapRefusedException;
import io.github.pedromalex.vault.domain.BootstrapToken;
import io.github.pedromalex.vault.domain.Client;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientNameTakenException;
import io.github.pedromalex.vault.domain.ClientRepository;
import io.github.pedromalex.vault.domain.SensitiveValue;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

final class ClientFakes {

    private ClientFakes() {
    }

    static final class Repository implements ClientRepository {

        final Map<ClientName, Client> clients = new LinkedHashMap<>();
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
    }

    static BootstrapToken token(String value) {
        return () -> Optional.ofNullable(value).map(SensitiveValue::ofUtf8);
    }
}
