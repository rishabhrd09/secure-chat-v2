# ADR-014: Migrations as a separate step, and least-privilege database roles

**Status:** Accepted (v2, Phase 1)

Phase 0 built its schema with `create_all()` and refused older databases at startup. That cannot evolve a production database, and a relay that can create tables can also drop them.

## Decision

- **Alembic** owns the schema. Revision `0001` is the v2 baseline. A database built by `create_all()` (v1 or v2.0.0a0) is refused with recovery guidance. Stamping it would hide drift: on PostgreSQL its constraints are named `devices_pkey` and the like, not the `pk_devices` that later migrations will refer to. No such database was ever deployed.
- A test builds the schema with the migrations and diffs it against the SQLAlchemy models (`compare_metadata`) on SQLite and on PostgreSQL. A model change without a migration fails CI.
- Production runs `secure-chat-admin migrate` as a **one-shot Compose service** before the relay starts. The relay checks that the database is at its revision and refuses to start otherwise. It never migrates in production. Development still migrates on startup for convenience.
- **Two roles:** `secure_chat_owner` owns the schema and is used only by `migrate`. `secure_chat_app` is the relay's role. Default privileges give it `SELECT, INSERT, UPDATE, DELETE` on tables the owner creates, and nothing else. It cannot create, alter, drop or truncate, and it has a 5-second statement timeout and a 40-connection cap. The rehearsal checks that it cannot create, drop or truncate tables or rewrite the audit log; the timeout and the cap are set in `10-roles.sh`.
- **The audit log is append-only** (migration 0002): a trigger refuses `UPDATE` and `DELETE` on `audit_events` for every role. A `REVOKE` would not last, because a restore recreates the table as the owner and the default privileges above grant the relay those rights again. The relay's role cannot `TRUNCATE`; the owner can, which is the deliberate way to clear the log.
- Every deploy backs up the database before migrating, because an older relay refuses a newer schema. Without a backup it stops; only a host that has no database yet goes on. Rolling back across a migration means restoring that backup with `secure-chat-restore --no-start`, then deploying the previous image.
- A restore replays the dump as the schema owner, not as the superuser, so a crafted dump can touch only this database's tables. Devices that are revoked at that moment are revoked again in the restored data, also as the schema owner, because a crafted dump can contain triggers. Backups are write-once: the instance role may write to `backups/` only with `If-None-Match: *` and cannot delete.
- The full test suite runs on PostgreSQL 17 in CI as well as SQLite, and found no dialect differences.

## Consequences

- SQL injection or code execution in the relay can still read and change rows, but not the schema. Destroying the table structure needs the owner credentials. Apart from Postgres itself, which creates the roles on first start, only the one-shot `migrate` container mounts them, and the restore script uses them. The relay never sees them.
- Rolling back across a migration means a restore. Backward-compatible (expand/contract) migrations would allow a plain image rollback. There are two migrations now, each shipped with the code that needs it, so rolling back across either is still a restore.
- Nothing trims the audit log, so it keeps who was active when for longer than the 90 days after which message records go. Each message adds about 270 bytes, so two devices that exchange messages at the rate limit all day add about 50 MB. The schema owner can clear the log by hand. Moving old rows elsewhere belongs to central log retention (Phase 3).
