package io.github.pedromalex.vault.application;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.domain.ApiKey;
import io.github.pedromalex.vault.domain.BootstrapRefusedException;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientNameTakenException;
import io.github.pedromalex.vault.domain.ClientScope;
import io.github.pedromalex.vault.domain.SensitiveValue;
import java.security.SecureRandom;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

class ClientUseCasesTest {

    private static final AuthenticatedClient ADMIN = Fakes.admin();

    private static final String TOKEN = "a-long-random-bootstrap-token-only-for-tests";

    private final ClientFakes.Repository repository = new ClientFakes.Repository();
    private final SecureRandom random = new SecureRandom();

    private static SensitiveValue presented(String token) {
        return SensitiveValue.ofUtf8(token);
    }

    private static String text(ApiKey key) {
        return new String(key.value().reveal(), UTF_8);
    }

    @Nested
    class Bootstrap {

        private final BootstrapAdmin bootstrap = new BootstrapAdmin(ClientFakes.token(TOKEN), repository, random, Fakes.auditTrail());

        @Test
        void theRightTokenCreatesTheFirstAdmin() {
            IssuedClient admin = bootstrap.bootstrap(presented(TOKEN), ClientName.of("first-admin"));

            assertThat(admin.scope()).isEqualTo(ClientScope.ADMIN);
            assertThat(repository.clients.get(ClientName.of("first-admin")).scope()).isEqualTo(ClientScope.ADMIN);
        }

        @Test
        void storesOnlyTheHashOfTheIssuedKey() {
            IssuedClient admin = bootstrap.bootstrap(presented(TOKEN), ClientName.of("first-admin"));

            assertThat(repository.clients.get(ClientName.of("first-admin")).keyHash()).isEqualTo(admin.key().hash());
            assertThat(text(admin.key())).startsWith("evk_");
        }

        @Test
        void worksOnlyOnce() {
            bootstrap.bootstrap(presented(TOKEN), ClientName.of("first-admin"));

            assertThatThrownBy(() -> bootstrap.bootstrap(presented(TOKEN), ClientName.of("second-admin")))
                    .isInstanceOf(BootstrapRefusedException.class);
            assertThat(repository.clients).hasSize(1);
        }

        @Test
        void aWrongTokenIsRefused() {
            assertThatThrownBy(() -> bootstrap.bootstrap(presented(TOKEN + "x"), ClientName.of("first-admin")))
                    .isInstanceOf(BootstrapRefusedException.class);
            assertThat(repository.clients).isEmpty();
        }

        @Test
        void withoutAConfiguredTokenEverythingIsRefused() {
            BootstrapAdmin disabled = new BootstrapAdmin(ClientFakes.token(null), repository, random, Fakes.auditTrail());

            assertThatThrownBy(() -> disabled.bootstrap(presented(TOKEN), ClientName.of("first-admin")))
                    .isInstanceOf(BootstrapRefusedException.class);
        }
    }

    @Nested
    class Registration {

        private final RegisterClient register = new RegisterClient(repository, random, Fakes.auditTrail());

        @Test
        void createsAClientWithTheRequestedScopeAndANewKey() {
            IssuedClient billing = register.register(ADMIN, ClientName.of("billing"), ClientScope.CLIENT);

            assertThat(billing.scope()).isEqualTo(ClientScope.CLIENT);
            assertThat(repository.clients.get(ClientName.of("billing")).keyHash()).isEqualTo(billing.key().hash());
        }

        @Test
        void everyClientGetsADifferentKey() {
            IssuedClient first = register.register(ADMIN, ClientName.of("billing"), ClientScope.CLIENT);
            IssuedClient second = register.register(ADMIN, ClientName.of("payroll"), ClientScope.CLIENT);

            assertThat(first.key().hash()).isNotEqualTo(second.key().hash());
        }

        @Test
        void aNameAlreadyInUseIsRefused() {
            register.register(ADMIN, ClientName.of("billing"), ClientScope.CLIENT);

            assertThatThrownBy(() -> register.register(ADMIN, ClientName.of("billing"), ClientScope.ADMIN))
                    .isInstanceOf(ClientNameTakenException.class);
        }
    }
}
