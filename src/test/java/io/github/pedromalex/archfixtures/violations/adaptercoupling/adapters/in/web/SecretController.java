package io.github.pedromalex.archfixtures.violations.adaptercoupling.adapters.in.web;

import io.github.pedromalex.archfixtures.violations.adaptercoupling.adapters.out.persistence.SecretRepository;

/** Breaks rule 4: a web adapter reaches into the persistence adapter. */
public class SecretController {

    private final SecretRepository repository = new SecretRepository();

    public Object get() {
        return repository.findAll();
    }
}
