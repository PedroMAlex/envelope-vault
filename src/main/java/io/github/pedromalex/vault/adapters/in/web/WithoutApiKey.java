package io.github.pedromalex.vault.adapters.in.web;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * A handler that authenticates its caller by other means, so it takes no API key. Must match an exempt
 * path of {@link ApiKeyAuthenticationFilter}.
 */
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
@interface WithoutApiKey {
}
