package io.github.pedromalex.vault.domain;

/**
 * What a client did, as the audit trail records it (T6): one of its own secret operations, or an admin
 * operation: on another client, or a master key rotation. The names are part of the MAC input.
 */
public enum AuditOperation {
    READ,
    WRITE,
    LIST,
    DELETE,
    REGISTER_CLIENT,
    REVOKE_KEY,
    GRANT_POLICY,
    REMOVE_POLICY,
    START_KEK_ROTATION,
    FINISH_KEK_ROTATION
}
