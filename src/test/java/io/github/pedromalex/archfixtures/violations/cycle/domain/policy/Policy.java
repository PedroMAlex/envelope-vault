package io.github.pedromalex.archfixtures.violations.cycle.domain.policy;

import io.github.pedromalex.archfixtures.violations.cycle.domain.secret.Secret;

/** Other half of a cycle that breaks rule 5. */
public class Policy {

    private Secret secret;
}
