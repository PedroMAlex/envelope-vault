package io.github.pedromalex.archfixtures.violations.applicationleak.application;

import org.springframework.stereotype.Service;

/** Breaks rule 2: the application layer depends on Spring. */
@Service
public class ReadSecret {

    public void read() {
    }
}
