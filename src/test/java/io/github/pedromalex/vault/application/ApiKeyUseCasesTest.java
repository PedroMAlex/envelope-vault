package io.github.pedromalex.vault.application;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientNotFoundException;
import io.github.pedromalex.vault.domain.ClientScope;
import java.security.SecureRandom;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

class ApiKeyUseCasesTest {

    private static final AuthenticatedClient ADMIN = Fakes.admin();

    private final ClientFakes.Repository repository = new ClientFakes.Repository();
    private final RegisterClient register = new RegisterClient(repository, new SecureRandom(), Fakes.auditTrail());
    private final AuthenticateClient authenticate = new AuthenticateClient(repository, new ClientFakes.Policies(repository));
    private final RevokeClient revoke = new RevokeClient(repository, Fakes.auditTrail());

    private IssuedClient registered(String name, ClientScope scope) {
        return register.register(ADMIN, ClientName.of(name), scope);
    }

    private static String keyOf(IssuedClient issued) {
        return new String(issued.key().value().reveal(), UTF_8);
    }

    /** What a console session does on every request: find its client again, by id, as it is now. */
    @Nested
    class Reload {

        @Test
        void anActiveClientComesBackWithItsScopeAndPolicies() {
            IssuedClient admin = registered("ops", ClientScope.ADMIN);

            assertThat(authenticate.reload(admin.id())).hasValueSatisfying(client -> {
                assertThat(client.id()).isEqualTo(admin.id());
                assertThat(client.scope()).isEqualTo(ClientScope.ADMIN);
            });
        }

        @Test
        void aRevokedClientComesBackAsNobody() {
            IssuedClient admin = registered("ops", ClientScope.ADMIN);
            revoke.revoke(ADMIN, admin.id());

            assertThat(authenticate.reload(admin.id())).isEmpty();
        }

        @Test
        void anUnknownClientComesBackAsNobody() {
            assertThat(authenticate.reload(ClientId.newId())).isEmpty();
        }
    }

    @Nested
    class Authentication {

        @Test
        void anIssuedKeyIdentifiesItsClientAndScope() {
            IssuedClient billing = registered("billing", ClientScope.CLIENT);

            assertThat(authenticate.authenticate(keyOf(billing)))
                    .hasValueSatisfying(client -> {
                        assertThat(client.id()).isEqualTo(billing.id());
                        assertThat(client.scope()).isEqualTo(ClientScope.CLIENT);
                    });
        }

        @Test
        void aMissingOrMalformedKeyAuthenticatesNobody() {
            registered("billing", ClientScope.CLIENT);

            assertThat(authenticate.authenticate(null)).isEmpty();
            assertThat(authenticate.authenticate("")).isEmpty();
            assertThat(authenticate.authenticate("not-a-key")).isEmpty();
        }

        @Test
        void aWellFormedKeyThatWasNeverIssuedAuthenticatesNobody() {
            registered("billing", ClientScope.CLIENT);

            assertThat(authenticate.authenticate("evk_" + "A".repeat(43))).isEmpty();
        }
    }

    @Nested
    class Revocation {

        @Test
        void aRevokedKeyStopsAuthenticatingAtOnce() {
            IssuedClient billing = registered("billing", ClientScope.CLIENT);

            revoke.revoke(ADMIN, billing.id());

            assertThat(authenticate.authenticate(keyOf(billing))).isEmpty();
        }

        @Test
        void revokingOneClientLeavesTheOthersWorking() {
            IssuedClient billing = registered("billing", ClientScope.CLIENT);
            IssuedClient payroll = registered("payroll", ClientScope.CLIENT);

            revoke.revoke(ADMIN, billing.id());

            assertThat(authenticate.authenticate(keyOf(payroll))).isPresent();
        }

        @Test
        void revokingTwiceIsHarmless() {
            IssuedClient billing = registered("billing", ClientScope.CLIENT);

            revoke.revoke(ADMIN, billing.id());
            revoke.revoke(ADMIN, billing.id());

            assertThat(authenticate.authenticate(keyOf(billing))).isEmpty();
        }

        @Test
        void anUnknownClientIsNotFound() {
            assertThatThrownBy(() -> revoke.revoke(ADMIN, ClientId.newId())).isInstanceOf(ClientNotFoundException.class);
        }
    }
}
