package io.github.pedromalex.vault.domain;

/**
 * What a client did, as the audit trail records it (T6): one of its own secret operations, or an admin
 * operation: on another client, or a master key rotation, the retirement
 * of the KEK key it moved away from, or the response to a leaked master key and the paths it affected; or an
 * admin opening or closing a console session (ADR-0005), where a refused login is a {@link #OPEN_SESSION} with
 * {@link AuditOutcome#DENIED}. The names are part of the MAC input.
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
    FINISH_KEK_ROTATION,
    DISABLE_KEK_KEY,
    DESTROY_KEK_KEY,
    START_KEK_INCIDENT,
    FINISH_KEK_INCIDENT,
    INCIDENT_AFFECTED_PATH,
    OPEN_SESSION,
    CLOSE_SESSION
}
