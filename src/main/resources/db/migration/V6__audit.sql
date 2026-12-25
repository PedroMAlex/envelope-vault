-- The audit trail of secret operations (threat T6, ADR-0004). Each entry stores the MAC of the entry
-- before it and its own MAC, both computed with the audit key, which is not in the database: someone who
-- can only write here cannot edit, remove or insert an entry without breaking the chain.
-- The application only ever inserts into this table.
create table audit_entry (
    sequence     bigint      primary key check (sequence > 0),
    occurred_at  timestamptz not null,
    -- No foreign key: the trail must outlive whatever it talks about.
    client_id    uuid        not null,
    operation    varchar(16) not null check (operation in ('READ', 'WRITE', 'LIST', 'DELETE')),
    -- Absent for a listing of everything.
    path         varchar(256),
    -- Absent when no single version is involved.
    version      integer     check (version > 0),
    outcome      varchar(16) not null check (outcome in ('ALLOWED', 'DENIED', 'NOT_FOUND')),
    previous_mac bytea       not null,
    mac          bytea       not null
);

create index audit_entry_client_id on audit_entry (client_id);
create index audit_entry_occurred_at on audit_entry (occurred_at);

-- Exactly one row, ever: the last entry of the chain. Every audited operation locks it with
-- SELECT ... FOR UPDATE in its own transaction, so two operations never link to the same entry.
-- The MAC is null only while the chain is empty; the application then links to its fixed initial value.
create table audit_head (
    singleton boolean primary key default true check (singleton),
    sequence  bigint  not null check (sequence >= 0),
    mac       bytea,
    check ((sequence = 0) = (mac is null))
);

insert into audit_head (sequence, mac) values (0, null);
