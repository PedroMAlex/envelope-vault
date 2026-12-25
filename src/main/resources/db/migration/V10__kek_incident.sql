-- Response to a leaked master key (threat T3, ADR-0002). Exactly one row, ever: the latest incident, or nothing
-- yet while every column is null. A start and each batch lock it with SELECT ... FOR UPDATE, and a restart finds
-- where the last batch stopped.
create table kek_incident (
    singleton      boolean primary key default true check (singleton),
    -- The admin who started it; the end and the affected paths are recorded in the audit trail on their behalf.
    started_by     uuid,
    -- The KEK key every new data key is wrapped by: the primary when the incident started.
    target_key_id  integer,
    started_at     timestamptz,
    finished_at    timestamptz,
    -- The last version a batch went through, in (secret_id, version) order.
    cursor_secret  uuid,
    cursor_version integer,
    -- Versions that could not be opened, so they keep their old data key. Anything but zero needs a look.
    skipped        integer     not null default 0 check (skipped >= 0),
    check ((started_by is null) = (target_key_id is null) and (started_by is null) = (started_at is null)),
    check (started_by is not null or finished_at is null),
    check ((cursor_secret is null) = (cursor_version is null))
);

insert into kek_incident (singleton) values (true);

-- The secret paths the latest incident went through: their owners must change the values at the source. Paths,
-- never values. A new incident empties it. No foreign key: a secret deleted meanwhile was affected all the same.
create table kek_incident_affected_path (
    path varchar(256) primary key
);

alter table audit_entry
    drop constraint audit_entry_operation_check,
    add constraint audit_entry_operation_check check (operation in (
        'READ', 'WRITE', 'LIST', 'DELETE', 'REGISTER_CLIENT', 'REVOKE_KEY', 'GRANT_POLICY', 'REMOVE_POLICY',
        'START_KEK_ROTATION', 'FINISH_KEK_ROTATION', 'DISABLE_KEK_KEY', 'DESTROY_KEK_KEY',
        'START_KEK_INCIDENT', 'FINISH_KEK_INCIDENT', 'INCIDENT_AFFECTED_PATH'));
