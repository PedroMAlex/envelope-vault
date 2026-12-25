-- A revoked key stays in the table, so its hash can never be issued again by accident and the client keeps
-- its name; it just stops authenticating (threat T4).
alter table client add column revoked_at timestamptz;
