package io.github.pedromalex.archfixtures.violations.inwardleak.domain;

import io.github.pedromalex.archfixtures.violations.inwardleak.adapters.out.persistence.SecretEntity;

/** Breaks rule 3: the domain depends on an adapter. */
public class Secret {

    private SecretEntity entity;
}
