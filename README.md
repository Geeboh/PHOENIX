# PHOENIX clean foundation · 0.1.1

**Phase 0 is a tested resource-vault utility and a local reconstruction/handoff proof of concept. It is NOT the production TADA appliance, an independently bootable recovery USB, or a UAT-ready release. No legacy TADA or Proxmox installation was changed.**

The owner directed a clean foundation, resource consolidation first, then PHOENIX reconstruction, then an independent minimum TADA. Existing six-feature resource definitions are preserved as discovery-only knowledge, not admitted or executed.

## Quick start: vault first

Requirements: Linux, Python 3.11+ (qualified with 3.12), OpenSSL 3 for PHOENIX signing. No pip dependencies, database server, Git, OMP, model access, or network required for local consolidation. The vault accepts only explicitly selected source directories and uses a private data-volume location. Check the **actual** mounts first:

```sh
bash scripts/audit-boot-volume.sh
```

Run from the approved canonical PHOENIX checkout on a separate data filesystem, not the old TADA checkout. Confirm the resource path and available space first. The default free-space floor is 64 GiB and vault ceiling is 1 TiB; do not shrink these to bypass genuine capacity constraints.

```sh
python3 scripts/build.py
python3 scripts/boot_first.py --vault /approved/data/phoenix-vault \
  --root /approved/existing/resource-store \
  --root /opt/tada/releases
```

`boot_first.py` refuses a vault on the boot filesystem before creating anything. It reports actual device IDs, current filesystem free bytes and selected root placement, then invokes the metadata-only index. Add `--preflight-only` for no writes anywhere. `index` creates a metadata inventory in the vault only. The optional `index --verify` reads and hashes candidate payloads without copying or granting cleanup authority. Ordinary index does not read all payloads, copy payloads, delete files, follow symlinks, traverse other mount devices, or infer that a temporary name is garbage. Add explicit actual data roots if necessary. Do not select `/` or an entire live source/configuration tree. Missing paths block the operation. The archive can include the boot audit script, but the standalone vault executable is sufficient for indexing.

After inspecting the inventory and measured capacity, use **the data roots you intend to retain**:

```sh
python3 dist/phoenix-vault.pyz consolidate \
  --vault /approved/data/phoenix-vault \
  --root /approved/existing/resource-store
python3 dist/phoenix-vault.pyz status --vault /approved/data/phoenix-vault
```

The tool streams candidate files, computes SHA-256, durably publishes one canonical object per identity, records source paths and metadata in per-run JSONL journals, and never modifies source files during index or consolidation. It skips common temporary, mutable, sensitive, cache and development paths; unknown extensions are reported. Use `--include-suffix .ext` for a reviewed additional data format, not as a way to include secrets. Classification is only a hint, not evidence of licensing, trust, coverage or admission. Duplicate candidates are checked by hash; known size matches avoid unnecessary temporary copies. Reuse proofs are private to one lease. Incomplete stages remain in separate `staging/`, not in `objects/`.

PHOENIX later consumes exactly this path, `--seed /approved/data/phoenix-vault/objects`, and independently verifies its signed pins. Catalogues and filenames never authorise admission. The vault is an initial serial import utility; the production-scale tile/object and filesystem qualification is outstanding.

### Reclamation is deliberately separate

Do not run a cleanup on live `/opt/tada/releases`, the TADA checkout, active databases, or a running TADA resource writer. The program will not automatically delete temporary files or whole release trees. Use `docs/VAULT-CLEANUP.md` for a reviewed, inactive-data-only retirement and restore workflow. Full source/lifecycle archive and boot relocation follow `docs/PROXMOX-HANDOFF.md`. Physical space reclaimed depends on snapshots, open references and filesystem allocation.

## Qualification and source

```sh
python3 scripts/architecture_gate.py
python3 scripts/build.py
python3 -m unittest discover -s tests -v
python3 dist/phoenix.pyz library --manifest module-library/tasmania-core-discovery.json
```

The three zipapps are reproducible builds from separate source packages. `vault` does not contain PHOENIX/TADA implementation; `phoenix` does not contain TADA installer code; `tada_core` is an independent minimal receiver. Each embeds the shared wire-contract implementation. `scripts/make_fixture.py` creates disposable encrypted test signing keys, signed exact inputs and no derived outputs. **Never reuse those test keys for deployment.** Tests generate and delete isolated fixtures only. See `docs/QUALIFICATION.md` for evidence scope and remaining gates.

Data flow: approved roots → vault objects and provenance → separately signed desired-state plan → PHOENIX verified closure → signed handoff → TADA receiver verifies/imports → isolated candidate startup/auth/resource probes → active local bootstrap. PHOENIX does not start, install, supervise or grow TADA. Growth is frozen until complete target qualification.

The initial inventory now reports per-root logical byte totals, same-device placement, skipped directories and observed vault free bytes. Metadata journal rows use bounded cohorts (128 records or one second); objects retain independent durable publication and reclaim receipts retain individual ordered barriers. A terminal complete journal is required before any cleanup is eligible. Physical savings are never inferred from logical sizes.

## In-place resource reuse and boot cleanup

See [in-place references and offline boot release comparison](docs/INPLACE-REFERENCES.md). Prefer non-copying reference inventories for data already on the Vault filesystem. Signed v2 handoffs distinguish external references from materialized objects; original v1 portable handoffs remain supported. Hidden release trees require exact comparison, held data snapshot protection and exclusive offline reclamation.

## Isolated operator rehearsal and resource discovery

See [local rehearsal and inventory matching](docs/LOCAL-REHEARSAL.md) for a one-command synthetic reconstruction/handoff exercise on an approved data volume and read-only discovery of known module pins in a completed Vault reference run. These do not deploy TADA or authorize production admission.

## Owner-approved recovery programme

PHOENIX is the official installation and recovery foundation, with TADA retaining independent admission and activation. See the [approved mandate](docs/RECOVERY-MANDATE.md) and [first executable increment](docs/PROGRAMME-INCREMENT-01.md) for bounded interchangeable Vault block adapters, event-driven recursive dependencies, progressive capacity reservation and the unified local installer/recovery prototype. These extend the existing v1/v2 paths without granting production admission or source-deletion authority.

The [second recovery increment](docs/PROGRAMME-INCREMENT-02.md) adds signed large-resource block maps, read-only candidate-plan description, direct alternative file-range sources and independently verified authenticated range serving. This is an isolated local qualification path, not a production regional installation.
