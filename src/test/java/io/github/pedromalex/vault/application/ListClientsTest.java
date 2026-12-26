package io.github.pedromalex.vault.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientScope;
import io.github.pedromalex.vault.domain.ClientSummary;
import io.github.pedromalex.vault.domain.PathPolicy;
import java.security.SecureRandom;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The console lists every client with what an admin manages: scope, policies and whether its key still works.
 * The listing carries no API key and no key hash at all (T5): the summary type has no place for them.
 */
class ListClientsTest {

    private static final AuthenticatedClient ADMIN = Fakes.admin();

    private final ClientFakes.Repository clients = new ClientFakes.Repository();
    private final ClientFakes.Policies policies = new ClientFakes.Policies(clients);
    private final RegisterClient register = new RegisterClient(clients, new SecureRandom(), Fakes.auditTrail());
    private final GrantPolicy grant = new GrantPolicy(policies, Fakes.auditTrail());
    private final RevokeClient revoke = new RevokeClient(clients, Fakes.auditTrail());
    private final ListClients list = new ListClients(clients);

    @Test
    void listsEveryClientByNameWithItsScopePoliciesAndKeyState() {
        IssuedClient reports = register.register(ADMIN, ClientName.of("reports"), ClientScope.CLIENT);
        IssuedClient billing = register.register(ADMIN, ClientName.of("billing"), ClientScope.CLIENT);
        register.register(ADMIN, ClientName.of("ops-admin"), ClientScope.ADMIN);
        grant.grant(ADMIN, reports.id(), PathPolicy.parse("reports/*"));
        grant.grant(ADMIN, reports.id(), PathPolicy.parse("payments/invoices/*"));
        revoke.revoke(ADMIN, billing.id());

        List<ClientSummary> listed = list.list();

        assertThat(listed)
                .extracting(summary -> summary.name().value(), ClientSummary::scope, ClientSummary::revoked)
                .containsExactly(
                        tuple("billing", ClientScope.CLIENT, true),
                        tuple("ops-admin", ClientScope.ADMIN, false),
                        tuple("reports", ClientScope.CLIENT, false));
        ClientSummary reportsSummary = byName(listed, "reports");
        assertThat(reportsSummary.id()).isEqualTo(reports.id());
        assertThat(reportsSummary.policies().policies()).containsExactlyInAnyOrder(
                PathPolicy.parse("reports/*"), PathPolicy.parse("payments/invoices/*"));
        assertThat(byName(listed, "billing").policies().policies()).isEmpty();
    }

    @Test
    void withNoClientsTheListIsEmpty() {
        assertThat(list.list()).isEmpty();
    }

    private static ClientSummary byName(List<ClientSummary> listed, String name) {
        return listed.stream().filter(summary -> summary.name().value().equals(name)).findFirst().orElseThrow();
    }
}
