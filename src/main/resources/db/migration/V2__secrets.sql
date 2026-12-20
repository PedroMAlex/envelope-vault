-- A secret is a path with an immutable identity; its values live in versions.
-- Nothing here is readable without the master key (threat T1): values are AES256_GCM ciphertext,
-- data keys are wrapped by the master key, and kek_key_id only names which master key wrapped them.
create table secret (
    id         uuid         primary key,
    path       varchar(256) not null unique,
    created_at timestamptz  not null default now()
);

create table secret_version (
    secret_id   uuid        not null references secret (id) on delete cascade,
    version     integer     not null check (version > 0),
    ciphertext  bytea       not null,
    wrapped_dek bytea       not null,
    kek_key_id  integer     not null,
    created_at  timestamptz not null default now(),
    primary key (secret_id, version)
);

create index secret_version_kek_key_id on secret_version (kek_key_id);
