-- Admin operations on clients, keys and policies enter the same audit chain (threat T6). Both new
-- columns are part of what each entry's MAC covers.
alter table audit_entry
    -- The client an admin operation acted on.
    add column subject_id uuid,
    -- The path policy granted or removed, as written, e.g. 'payments/*'.
    add column policy varchar(260),
    drop constraint audit_entry_operation_check,
    add constraint audit_entry_operation_check check (operation in (
        'READ', 'WRITE', 'LIST', 'DELETE', 'REGISTER_CLIENT', 'REVOKE_KEY', 'GRANT_POLICY', 'REMOVE_POLICY'));

-- What GET /v1/admin/audit filters on; the newest-first paging walks the primary key.
create index audit_entry_client_id on audit_entry (client_id);
create index audit_entry_subject_id on audit_entry (subject_id);
create index audit_entry_occurred_at on audit_entry (occurred_at);
