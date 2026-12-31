# In-place Vault resource references and hidden boot release reclamation

## Default: register, do not copy

Build locally, then use the data-volume Vault. `reference` records the source roots and their filesystem/inode identity, file stamps, logical candidate sizes and hash-name hints. It writes only bounded journal metadata, never resource files, symlinks, hardlinks or replicas. A hash-shaped filename is just a hint. Explicit `--verify` hashes eligible files and records their content identities without importing, including ordinary filenames; scope that expensive operation to the needed data. Neither mode grants deletion authority.

```sh
python3 scripts/build.py
python3 dist/phoenix-vault.pyz reference --vault /approved/data/vault --root /approved/data/resources
```

The printed completed run ID is the catalogue selection. Inspect `status` and the journal. If an empty, owner-owned Vault has inherited mode 2700, the following narrowly scoped repair clears inherited setgid using a directory FD (existing nonempty directories or other permissions are refused). The error now prints the actual mode and owner; fresh internal private directories are normalized when created.

```sh
python3 dist/phoenix-vault.pyz repair-private-dir --vault /approved/data/vault
```

Use `scripts/boot_first.py --reference` when boot pressure is the priority. Preflight refuses a vault on the boot filesystem, and reference mode refuses other source filesystems. Prefer stable canonical data-volume directories rather than transient mount aliases or release selectors. Keep referenced files out of garbage collection; re-index after any authorized source migration. Unknown, sensitive, temporary or mutable data is not automatically admitted.

## Consume a pinned reference

With a separately approved, signed reconstruction plan and an explicit bootstrap seed, append:

```sh
# Additional arguments to phoenix.pyz reconstruct:
--vault /approved/data/vault --reference-run EXACT_COMPLETED_RUN_ID
```

The engine streams a completed reference journal, selects only matching signed SHA-256 and byte pins, and verifies the selected file using descriptor-relative no-symlink traversal and before/after metadata and content checks. Hash-name hints are never trusted without the content check. Non-hash-named data requires a verified inventory of the relevant root. References do not reserve space for resource copies, do not create CAS payloads, and can feed derived recipes. Bootstrap executables remain materialized; derived outputs are materialized unless the exact same pin is already an eligible referenced source. A selected corrupt or missing reference stops closure; no silent copy or download substitutes for it.

For the explicit in-place handoff, add `--reference-resources` to the existing `tada-core.pyz install` command. The signed v2 envelope binds `references.json` to the receipt and distinguishes reference verification from local durable objects in the journal. The receiver independently verifies it and reads pinned external files without copying them. The target must share the source filesystem and be disjoint from the resource roots. A normal v1 handoff is still portable and works unchanged. Reference v2 is **not an independent copy**, is tied to filesystem/inode identity and currently supports only an explicit in-place receiver, not automatic conversion into a portable v1 archive. The bootstrap probe still has its original small-resource limit; this is not a large-file serving module or complete Tasmania qualification. A surviving record is not authority to delete or relocate the referenced resource. Reconstruct with a separate store when changing reference policy.

## Hidden underlying boot release trees: host procedure

The hidden lower directory behind a live bind mount must be examined on the Proxmox host, not by traversing the bind mount in the guest. Run the comparison from a checkout on the data volume. The tool obtains dataset mountpoints from ZFS and verifies them through findmnt, requires distinct filesystem devices, rejects nested mounts, and only compares recognized release directory names against an existing counterpart. It fingerprints relative paths, each regular file's SHA-256, mode, UID/GID, mtime, xattrs (including ACL xattrs), symlink text, and internal hardlink structure. External hardlinks, special files, unmatched names and differing metadata are retained, not deleted. It never follows symlinks during content traversal. Comparison is read-only on both release trees and writes a hashed report to a separate owner-only data-volume directory.

```sh
python3 scripts/boot_release_reclaim.py compare \
  --container-id CT_ID --boot-dataset POOL/CONTAINER_DATASET \
  --data-dataset POOL/DATASET --data-relative PATH/TO/releases \
  --report-dir /DATA_MOUNT/phoenix-boot-comparison
```

Check the exact `verified` and `retained` lists; names are not proof and missing or different counterparts are not reclaimed. Logical regular-file bytes are not expected ZFS physical savings. No implicit copying or archive of unverified trees.

### Explicitly offline reclaim, only after review

- Confirm the original container, all other users/writers, mounted namespaces, active/rollback selectors and retention needs. Stop the container in an authorized maintenance window. Do not stop a live service automatically; the script requires `pct status` to be stopped before verification and removal. The operator must also independently ensure exclusive access to both release roots; a stopped container only proves that one container is stopped.
- Create an approved **data dataset** snapshot after comparison and hold it using the tag `phoenix-boot-reclaim` (not a boot dataset snapshot). Verify snapshot access and retention/free-space implications. This preserves the data counterpart against future lifecycle garbage collection without a full duplicate copy at snapshot creation. The tool requires that hold and compares the protected snapshot tree as well as the live counterpart and boot original. Keep the hold until an independently restore-tested replacement archive is established. A snapshot on the same pool is not disaster backup.
- Verify actual archive restoration ability first, using a disposable destination on the data filesystem and the approved host restore procedure. The fixture proves exact restoration; real-host restoration is not qualified by hosted tests.
- Choose each exact verified name to reclaim. The command rechecks matching tree fingerprints and held snapshot, syncs the retained filesystem, records authorization durably, removes just the selected boot tree, and records completion. It refuses unsupported metadata, changed trees or unavailable snapshot. A partial interruption can leave an authorization receipt with partial removal; retain snapshot and check remaining source, live counterpart and protected archive before replanning. Never automatically replay a stale plan.

```sh
# TEMPLATE ONLY: substitute exact reviewed parameters, verified snapshot and release name.
python3 scripts/boot_release_reclaim.py reclaim \
  --container-id CT_ID --boot-dataset POOL/CONTAINER_DATASET \
  --data-dataset POOL/DATASET --data-relative PATH/TO/releases \
  --report-dir /DATA_MOUNT/phoenix-boot-comparison \
  --plan EXACT_REPORT_PATH --confirm-sha256 EXACT_REPORT_SHA256 \
  --retention-snapshot EXACT_HELD_SNAPSHOT_NAME \
  --release EXACT_VERIFIED_RELEASE --attest-exclusive-offline
```

Restore from the held counterpart through the approved full-metadata archive mechanism (e.g. root-managed rsync with archive, hardlinks, ACLs, xattrs and numeric ownership to a new disposable directory), and compare fingerprints before any authorized activation. No original source repo, container, current release selector, PostgreSQL data, cache or unrelated boot directory is modified by this workflow. Measure actual ZFS pool/dataset free space after each maintenance operation. Real boot reclamation, restoration, snapshot operation and host GitGuard checks remain operator-side qualification.


## Monitoring large inventories

The first scan can take time even in reference-only mode: each candidate still requires metadata discovery and durable journal registration. Watch the existing writer from a second terminal with:

```sh
watch -n 5 'python3 dist/phoenix-vault.pyz status --vault /approved/data/vault'
```

New runs print throttled measured entry counts, durable entries and average entry rate to stderr while preserving stdout as the final JSON report. A stationary heartbeat is a symptom to investigate, not proof of failure or permission to restart a writer. Never start a second scan merely to obtain a progress display. The status/terminal counters are advisory; the completed durable journal is authoritative. Do not claim a completion ETA without a known total.

On a Proxmox host, a container-owned checkout may fail Git's dubious-ownership check. Do not add a host-wide safe.directory exception or change GitGuard/ownership. Use a host-root-owned independently verified copy of the required comparison code, e.g. a small staging directory in /run with each source file's digest pinned from the exact reviewed revision; Python isolated mode avoids importing from the container checkout. Keep the host report on the designated data dataset. There is no need to clone a large repo or run Git on the host against the container-owned checkout.
