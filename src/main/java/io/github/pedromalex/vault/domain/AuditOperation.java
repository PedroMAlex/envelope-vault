package io.github.pedromalex.vault.domain;

/** What a client did to secrets, as the audit trail records it (T6). The names are part of the MAC input. */
public enum AuditOperation {
    READ,
    WRITE,
    LIST,
    DELETE
}
