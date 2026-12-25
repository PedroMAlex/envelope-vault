-- Routine rotation of the master key (threat T3, ADR-0002). Exactly one row, ever: the latest rotation, or
-- nothing yet while every column is null. A start and each batch lock it with SELECT ... FOR UPDATE, so two
-- admins never start two rotations, and a restart finds where the last batch stopped.
create table kek_rotation (
    singleton      boolean primary key default true check (singleton),
    -- The admin who started it; the end is recorded in the audit trail on their behalf.
    started_by     uuid,
    -- The KEK key every data key ends up wrapped by: the primary when the rotation started.
    target_key_id  integer,
    started_at     timestamptz,
    finished_at    timestamptz,
    -- The last version a batch went through, in (secret_id, version) order.
    cursor_secret  uuid,
    cursor_version integer,
    check ((started_by is null) = (target_key_id is null) and (started_by is null) = (started_at is null)),
    check (started_by is not null or finished_at is null),
    check ((cursor_secret is null) = (cursor_version is null))
);

insert into kek_rotation (singleton) values (true);

-- Start and end of a rotation enter the audit chain. The new names are longer than the old limit of 16.
alter table audit_entry
    alter column operation type varchar(32),
    drop constraint audit_entry_operation_check,
    add constraint audit_entry_operation_check check (operation in (
        'READ', 'WRITE', 'LIST', 'DELETE', 'REGISTER_CLIENT', 'REVOKE_KEY', 'GRANT_POLICY', 'REMOVE_POLICY',
        'START_KEK_ROTATION', 'FINISH_KEK_ROTATION'));
