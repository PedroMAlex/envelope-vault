-- ADR-0005, decision 6: an admin opening or closing a console session, and a refused login (an OPEN_SESSION that
-- was DENIED), enter the audit trail. A refused login whose key matched nobody names the nil UUID as its client,
-- so client_id stays not null and the MAC layout of ADR-0004 does not change.
alter table audit_entry
    drop constraint audit_entry_operation_check,
    add constraint audit_entry_operation_check check (operation in (
        'READ', 'WRITE', 'LIST', 'DELETE', 'REGISTER_CLIENT', 'REVOKE_KEY', 'GRANT_POLICY', 'REMOVE_POLICY',
        'START_KEK_ROTATION', 'FINISH_KEK_ROTATION', 'DISABLE_KEK_KEY', 'DESTROY_KEK_KEY',
        'START_KEK_INCIDENT', 'FINISH_KEK_INCIDENT', 'INCIDENT_AFFECTED_PATH',
        'OPEN_SESSION', 'CLOSE_SESSION'));
