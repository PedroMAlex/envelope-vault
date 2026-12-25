package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.domain.ClientScope;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * The scope a key needs to call a controller or one of its methods; a method annotation wins over the
 * class one. A handler with neither this nor {@link WithoutApiKey} is refused to everyone.
 */
@Target({ElementType.TYPE, ElementType.METHOD})
@Retention(RetentionPolicy.RUNTIME)
@interface RequiresScope {

    ClientScope value();
}
