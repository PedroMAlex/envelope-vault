package io.github.pedromalex.archfixtures.violations.domainleak.domain;

import org.springframework.stereotype.Component;

/** Breaks rule 1: the domain depends on Spring. */
@Component
public class SpringAwareSecret {
}
