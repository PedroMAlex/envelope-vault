-- KEK keys a routine rotation moved away from, on their way out of the keyset (threat T3, ADR-0002). A key is
-- disabled once no version references it, its destruction is allowed after the grace period, and the vault records
-- the destruction when it starts without the key, since only the operator writes the keyset. Rows stay after the
-- destruction: they are the history an admin reads.
create table kek_retired_key (
    key_id         integer primary key,
    -- The admin who started the rotation that retired the key; its audit entries are on their behalf.
    retired_by     uuid        not null,
    disabled_at    timestamptz,
    -- disabled_at plus the grace configured at that moment, so a later change of the setting moves no date.
    destroyable_at timestamptz,
    destroyed_at   timestamptz,
    check ((disabled_at is null) = (destroyable_at is null)),
    check (destroyable_at is null or destroyable_at >= disabled_at)
);

-- Disabling and destroying a retired key enter the audit chain.
alter table audit_entry
    drop constraint audit_entry_operation_check,
    add constraint audit_entry_operation_check check (operation in (
        'READ', 'WRITE', 'LIST', 'DELETE', 'REGISTER_CLIENT', 'REVOKE_KEY', 'GRANT_POLICY', 'REMOVE_POLICY',
        'START_KEK_ROTATION', 'FINISH_KEK_ROTATION', 'DISABLE_KEK_KEY', 'DESTROY_KEK_KEY'));
