# Vault: review, reclaim and restore

For resources already on the data volume, the preferred first operation is `reference` (see [in-place resource references](INPLACE-REFERENCES.md)). Use `index` for general inventory and `consolidate` only for explicitly selected data requiring an independent local object. In-place references never authorize deletion. Each run has a unique ID and `runs/<id>.jsonl`, with root path, relative path, device/inode, byte size, modification/change stamps, permissions, owner/group, link count, import result and exact SHA-256 when adopted. `status` is advisory and does not establish admission. A non-zero/incomplete run is never a cleanup authority. Every original remains untouched.

## Guarded ordinary-data reclamation

This is *not* an old source/release retirement manager. It is only for owner-approved ordinary data files in a deliberately isolated inactive owner-only `phoenix-retired-*` directory, after the operator has independently stopped/safely detached all writers and resolved all live/rollback references. The tool cannot establish that LXC services or Git worktrees have stopped using a directory. Do not rename a live tree to meet the name check; do the guarded retirement procedure first.

1. Copy/archive any directories, source code, metadata and history requiring complete preservation independently; restore rehearsal first. Preserve original ACLs, xattrs, ownership, links, snapshots and history where applicable. This data-only utility deliberately refuses cleanup of file xattrs, multiple hardlinks, special modes and different owners/groups. It preserves bytes, relative path, mode and mtime for supported ordinary files, not full directory or application state.
2. Place only approved inactive data in an independently prepared, mode-0700 `phoenix-retired-<label>` root on the old filesystem. Consolidate that exact selected root; inspect its journal and then generate a plan. No automatic deletion of excluded or unknown items. Plans are limited to 1000 files per batch.
3. Review every entry, its bytes, exact identity, root and required vault capacity. Verify vault is on a **different** filesystem for boot reclamation. An explicit same-device override exists only for deliberate same-volume deduplication and fixture tests.

```sh
python3 dist/phoenix-vault.pyz consolidate --vault /code/tada-resource-vault --root /path/to/phoenix-retired-data
python3 dist/phoenix-vault.pyz plan-cleanup --vault /code/tada-resource-vault --run EXACT_COMPLETED_RUN_ID --inactive-retired-root /path/to/phoenix-retired-data
```

Read the resulting JSON plan, keep the printed SHA-256 and **separately approve the exact plan**. No reclaim until actual offline/independent host archive qualification and operator confirmation. The following command is intentionally not an executable default example: replace placeholders only after review and explicit approval.

```sh
python3 dist/phoenix-vault.pyz reclaim --vault /code/tada-resource-vault \
  --plan EXACT_REVIEWED_PLAN_PATH --confirm-sha256 EXACT_PRINTED_SHA256 \
  --attest-inactive-data-only
```

The tool rechecks every source identity and exact byte hash and every canonical copy before touching any source. Canonical copies, parent filesystem directories and plan mapping are synchronized; a durable per-entry authorization precedes unlink; source parent durability precedes credit. No directory deletion. If any preflight source changed/canonical copy is damaged, no source is removed. If a crash or error occurs mid-batch, completed/uncommitted entries remain distinguishable in `reclaims/`; do not replay blindly. Review partial receipt, verify canonical objects and generate a fresh plan for remaining paths. Logical removed bytes are not proof of physical free space, especially with ZFS snapshots/open files.

Restore the verified ordinary file bytes, relative paths, mode and mtime into a **new, separate empty target**:

```sh
python3 dist/phoenix-vault.pyz restore --vault /code/tada-resource-vault \
  --plan EXACT_REVIEWED_PLAN_PATH --confirm-sha256 EXACT_PRINTED_SHA256 \
  --target /approved/empty-restored-data
```

Never substitute this for full backup of a boot filesystem, Git repository, container, system service or database. The vault is a resource catalogue, not an independent backup: a second verified copy is still needed to resist a loss of the vault device itself.
