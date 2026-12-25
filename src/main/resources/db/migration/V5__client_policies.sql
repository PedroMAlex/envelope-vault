-- Path policies (threat T4): a client may use the secrets strictly under each prefix it was granted.
-- The prefix is stored without the trailing "/*". A client without rows here is permitted nothing.
create table client_policy (
    client_id  uuid         not null references client (id) on delete cascade,
    prefix     varchar(256) not null,
    created_at timestamptz  not null default now(),
    primary key (client_id, prefix)
);
