package io.github.pedromalex.vault.domain;

import java.util.Optional;

/**
 * Where the one-time bootstrap token comes from. Empty when the operator did not enable the
 * bootstrap, which then always refuses.
 */
public interface BootstrapToken {

    Optional<SensitiveValue> current();
}
