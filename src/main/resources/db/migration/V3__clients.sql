-- Client applications. The API key itself is never stored: only its SHA-256 (threat T5).
create table client (
    id         uuid        primary key,
    name       varchar(64) not null unique,
    scope      varchar(16) not null check (scope in ('client', 'admin')),
    key_hash   bytea       not null unique check (octet_length(key_hash) = 32),
    created_at timestamptz not null default now()
);

-- At most one row, ever: inserting it is what makes the bootstrap happen only once, even when two
-- requests race (the primary key admits a single true value).
create table bootstrap (
    done    boolean     primary key default true check (done),
    done_at timestamptz not null default now()
);
