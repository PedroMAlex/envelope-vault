package io.github.pedromalex.vault.adapters.in.web;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * The console login (ADR-0005): it takes an admin API key in the {@code Authorization} header and nothing else. A
 * session cannot open another one, and any other key gets the same 401 as an invalid one, not a 403 that would tell
 * the caller its key is valid.
 */
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
@interface SessionLogin {
}
