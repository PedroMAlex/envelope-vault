package io.github.pedromalex.vault.application;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientNotFoundException;
import io.github.pedromalex.vault.domain.ClientScope;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.PolicyNotFoundException;
import io.github.pedromalex.vault.domain.SecretPath;
import java.security.SecureRandom;
import org.junit.jupiter.api.Test;

class PolicyUseCasesTest {

    private static final AuthenticatedClient ADMIN = Fakes.admin();

    private static final PathPolicy PAYMENTS = PathPolicy.parse("payments/*");

    private final ClientFakes.Repository clients = new ClientFakes.Repository();
    private final ClientFakes.Policies policies = new ClientFakes.Policies(clients);
    private final RegisterClient register = new RegisterClient(clients, new SecureRandom(), Fakes.auditTrail());
    private final AuthenticateClient authenticate = new AuthenticateClient(clients, policies);
    private final GrantPolicy grant = new GrantPolicy(policies, Fakes.auditTrail());
    private final RemovePolicy remove = new RemovePolicy(policies, Fakes.auditTrail());

    private final IssuedClient billing = register.register(ADMIN, ClientName.of("billing"), ClientScope.CLIENT);
    private final String billingKey = new String(billing.key().value().reveal(), UTF_8);

    @Test
    void aNewClientHasNoPolicies() {
        assertThat(authenticate.authenticate(billingKey)).hasValueSatisfying(caller ->
                assertThat(caller.policies().policies()).isEmpty());
    }

    @Test
    void aGrantedPolicyComesWithTheNextAuthentication() {
        grant.grant(ADMIN, billing.id(), PAYMENTS);

        assertThat(authenticate.authenticate(billingKey)).hasValueSatisfying(caller ->
                assertThat(caller.policies().permits(SecretPath.of("payments/stripe-key"))).isTrue());
    }

    @Test
    void grantingTheSamePolicyTwiceKeepsOne() {
        grant.grant(ADMIN, billing.id(), PAYMENTS);
        grant.grant(ADMIN, billing.id(), PAYMENTS);

        assertThat(authenticate.authenticate(billingKey).orElseThrow().policies().policies()).containsExactly(PAYMENTS);
    }

    @Test
    void aRemovedPolicyStopsPermittingFromTheNextAuthentication() {
        grant.grant(ADMIN, billing.id(), PAYMENTS);

        remove.remove(ADMIN, billing.id(), PAYMENTS);

        assertThat(authenticate.authenticate(billingKey).orElseThrow().policies()
                .permits(SecretPath.of("payments/stripe-key"))).isFalse();
    }

    @Test
    void removingAPolicyTheClientDoesNotHaveIsNotFound() {
        assertThatThrownBy(() -> remove.remove(ADMIN, billing.id(), PAYMENTS)).isInstanceOf(PolicyNotFoundException.class);
    }

    @Test
    void grantingToAnUnknownClientIsNotFound() {
        assertThatThrownBy(() -> grant.grant(ADMIN, ClientId.newId(), PAYMENTS)).isInstanceOf(ClientNotFoundException.class);
    }

    @Test
    void policiesBelongToOneClientOnly() {
        IssuedClient payroll = register.register(ADMIN, ClientName.of("payroll"), ClientScope.CLIENT);
        grant.grant(ADMIN, billing.id(), PAYMENTS);

        String payrollKey = new String(payroll.key().value().reveal(), UTF_8);
        assertThat(authenticate.authenticate(payrollKey).orElseThrow().policies().policies()).isEmpty();
    }
}
