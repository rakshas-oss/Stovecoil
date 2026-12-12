# Intelligence snapshot recovery

The intelligence store is a single-host, single-writer snapshot store. It is not a journal or distributed database. Each commit validates and serializes one complete snapshot under the 64 MiB ceiling, writes a uniquely named sibling temporary file, syncs that file, atomically renames it to the committed path, and syncs the parent directory on Unix.

## Recovery contract

- A missing committed snapshot opens as an empty snapshot.
- A committed file that is malformed, truncated, unsupported, internally inconsistent, or larger than the configured ceiling is rejected. The loader does not silently replace it with empty state.
- Temporary sibling files are never considered committed state. A leftover temporary file from an interrupted pre-rename commit is ignored.
- A failed validation or serialization attempt happens before the committed path is replaced.
- The exclusive advisory lock prevents a second local process from opening the same store path concurrently. It does not provide distributed or network-filesystem coordination.
- Successful rename is the commit point. If the subsequent Unix parent-directory sync fails, `commit` returns `CommittedButDurabilityUnconfirmed` rather than a generic I/O error: the replacement may already be visible, so callers should reload before deciding whether to retry. Durability after the commit point remains subject to the underlying filesystem and platform guarantees.

## Regression coverage

The recovery tests verify fail-closed handling of malformed and truncated snapshots, rejection of a file over the 64 MiB limit before deserialization, and ignoring an orphan temporary file. Private unit-test hooks inject failures on both sides of rename: before rename, the previous snapshot remains committed and the temporary file is cleaned up; after rename, the new snapshot is visible and the error explicitly reports uncertain durability. The hooks are not exposed to production callers.

These tests do not simulate power loss or prove filesystem durability. Deployment qualification must still exercise the actual filesystem, mount options, operating system, and backup/restore process used in production. No retention or age-based deletion is performed: feed snapshots can be rolling, and age alone is not a safe basis for deleting vulnerability records or advisory provenance.


## Operator backup and restore

`IntelligenceStore::backup_to` writes the currently validated snapshot to a unique sibling staging file, syncs it, then publishes it with an atomic hard-link operation. Publication fails if the destination already exists, and readers never see a partially written destination. The staging file is removed after publication and the parent directory is synced on Unix. Filesystems that do not support hard links fail the backup rather than falling back to a partial-write-prone path. If publication occurred but cleanup or directory durability confirmation fails, `BackupPublishedButDurabilityUnconfirmed` reports that the destination may already exist; inspect it before retrying. The live store is not modified.

`IntelligenceStore::restore_from` reads a backup under the same 64 MiB bound, validates the complete snapshot and schema, then routes it through the normal write-sync-rename commit path. Invalid backups leave the committed store unchanged. Restore requires the caller to hold the store's exclusive local writer lock, as with all store operations.

These APIs provide deterministic local backup/restore mechanics and regression coverage; they do not replace off-host backup, filesystem-specific durability qualification, backup retention policy, or a tested disaster-recovery procedure. Store backups securely because vulnerability intelligence and provenance may be operationally sensitive.

## Release status: v0.1.0

The release includes bounded local snapshot persistence, exclusive advisory writer locking, staged write/sync/rename publication, validated backup and restore, and explicit reporting of post-publication durability uncertainty. These guarantees are scoped to the implemented local-store behavior.

This is not off-host replication, encryption, tamper-evident backup, a distributed lock, or a universal filesystem/power-loss guarantee. Qualify the actual filesystem and mount configuration and maintain independent off-host backups before relying on this store for disaster recovery.
