# Isolated operator reconstruction and handoff rehearsal

Run this only against an existing, explicitly approved **non-boot data filesystem** in the intended Linux environment. No live Vault, legacy TADA checkout, deployed service, service manager, container or mount configuration is changed. It needs Python 3.11+ and OpenSSL 3. It does not download anything or use any production resources or credentials.

```sh
python3 scripts/qualify_local.py --work-parent /approved/data
```

The runner refuses the boot filesystem before writing, retains a fresh private `phoenix-rehearsal-*` directory on the selected data volume, stages temporary cryptography files on that volume, and reserves 512 MiB of headroom above the default 64 GiB free-space floor. It creates **synthetic test keys** and tiny generated fixtures; never reuse the keys or targets for production. It does not need access to the actual data inventory. No service is started on a LAN interface or fixed port. Only owned disposable child processes are stopped.

The ten observable gates cover reproducible package identities, negative signature and explicit reference-policy admission controls, portable v1 cold reconstruction/independent installation, verification and two startups after source/store withdrawal, metadata-only reference registration, v2 reconstruction and installation, and independence from the PHOENIX store/Vault while referenced data remains available. The in-place path also proves refusal after deliberate withdrawal of the synthetic resource root and successful verification after its restoration. The two installations must provide the same exact resource catalogue while retaining distinct instance identities.

Each gate emits terminal progress and writes a private, durable `qualification.json` receipt. A failed gate records failure instead of emitting a success receipt. The output is a concise fixture-scope result and evidence path; the workspace remains available for inspection and deletion only under separate operator authority. The test keys, admin credentials, real local paths and complete host inventories must not be published.

Run this on a nominated development or target container only after checking the actual data mount and preserving any existing production state. Passing proves the isolated **local** reconstruction and handoff exercise on that environment; it is not physical boot, ZFS crash consistency, LAN/TLS, separate client-container qualification, real regional data qualification or owner UAT. Keep TADA growth frozen until the other gates in QUALIFICATION.md pass.

## Read-only module awareness using an existing inventory

The six discovery-only declarations can be matched to a completed reference inventory without copying or hashing the archive:

```sh
python3 scripts/build.py
python3 dist/phoenix.pyz library \
  --manifest module-library/tasmania-core-discovery.json \
  --vault /approved/data/vault --reference-run EXACT_RUN_ID
```

Optional `--verification-budget-bytes N` permits hashing a bounded set of selected candidates (never a full payload scan). It reserves each attempted object's complete indexed byte size and prioritises SHA-labelled matches; known-size unlabelled records are only candidates until exact hash verification. The default zero budget is metadata-only. A bounded sample of up to four locators per identity per match kind is kept in memory; reported match counts can exceed this sample. Unknown sizes may be discovered by checking an exact SHA hint, but unknown-size arbitrary filenames cannot be located by this method. Semantic legacy identities are not treated as byte hashes. Absence of a hint is not proof of absence from storage. A match—even one independently content-verified—is not a signed release plan, licence proof, full object closure, geographic completeness, or admission authority.

The completed inventory is streamed once and must have a durable terminal record. The actual Vault remains unchanged. Use its existing run ID rather than repeating large inventory scans.
