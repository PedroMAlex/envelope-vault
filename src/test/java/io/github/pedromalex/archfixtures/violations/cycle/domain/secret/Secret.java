package io.github.pedromalex.archfixtures.violations.cycle.domain.secret;

import io.github.pedromalex.archfixtures.violations.cycle.domain.policy.Policy;

/** Half of a cycle that breaks rule 5. */
public class Secret {

    private Policy policy;
}
