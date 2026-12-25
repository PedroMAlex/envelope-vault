package io.github.pedromalex.vault.application;

import java.util.OptionalLong;

/**
 * What checking the audit chain against a checkpoint found (T6, ADR-0004): either every entry holds, or the
 * sequence of the first one that does not. {@code checked} counts the entries that held, from the first.
 */
public record AuditVerification(long checked, OptionalLong brokenAt) {

    public static AuditVerification intact(long checked) {
        return new AuditVerification(checked, OptionalLong.empty());
    }

    /** Everything before {@code position} held; the entry there is wrong, missing or not the checkpoint's. */
    public static AuditVerification brokenAt(long position) {
        return new AuditVerification(position - 1, OptionalLong.of(position));
    }

    public boolean intact() {
        return brokenAt.isEmpty();
    }
}
