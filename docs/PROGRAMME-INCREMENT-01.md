# PHX-01/02/03 — first representation-neutral recovery increment

Owner mandate: [issue #2](https://github.com/Geeboh/PHOENIX/issues/2) and [Recovery Mandate](RECOVERY-MANDATE.md). Baseline: PR #1 exact head `75b1d66bf30ae89cad58cc296e9ec6382fc94d75`. No migration or reread of completed inventories is required. No live source retirement is authorised by this increment.

## Executable behaviour

- `shared/representations.py`: logical SHA-256 plus byte length; bounded independently verifiable blocks up to 4 MiB. Raw and zlib are alternative representations; the reference adapter uses existing fd-based stamp and path verification. Range reads validate the **entire bounded logical block** before returning any bytes. Invalid data, trailing compressed bytes and oversized decompression are refused. An encoded seed is explicit, not an authority. A valid alternative raw/zlib block can replace an unavailable or corrupt candidate. The private storage layout is an adapter detail; v1/v2 handoffs remain unchanged and publish canonical raw objects or explicitly authorised references. No automatic migration, deletion or cleanup authority.
- `phoenix-vault.pyz encode-block` adds a representation by exact pin; it retains source bytes and uses the Vault writer lease, entire Vault logical usage ceiling and physical free floor. Do not encode all existing content speculatively: measure first.
- `phoenix.pyz reconstruct --encoded-seed /approved/vault/representations --progressive ...` consumes alternative encoded blocks and admits only ready work within a conservative shared reservation. The normal all-plan preflight remains the default. Signed source nodes are independent blocks; recursive `concat` nodes express assembly and unlock dependants as proofs arrive, without a global phase. Duplicate identities do not occupy multiple worker slots. A failed or capacity-blocked dependency cannot produce a complete handoff. Persisted durable raw objects are verified/reused on restart; incomplete whole-object stages are not credited. A separately release-signed minimum plan can install while broader work is incomplete; no unsigned subset handoffs.
- `scripts/install_recover.py` implements a single **prototype** operator workflow for install or recovery using the same engine, separately signed trust inputs, exact requested plan and independently pinned receiver. It stages only a verified bootstrap executable on the target parent and delegates admission and activation. Repeating the same plan on an active qualified target is idempotent. The receiver checks the requested plan digest before making target writes. It is not a service updater and will refuse an unrelated installed target. Direct legacy v1/v2 receiver invocations remain supported.

## Try it on a new isolated directory (not the host Vault)

```sh
python3 scripts/build.py
python3 scripts/make_fixture.py --output /approved/scratch/fixture
python3 scripts/install_recover.py --phoenix dist/phoenix.pyz \
  --seed /approved/scratch/fixture/seed --store /approved/scratch/store \
  --target /approved/scratch/target --plan /approved/scratch/fixture/plan.json \
  --plan-signature /approved/scratch/fixture/plan.sig \
  --release-pub /approved/scratch/fixture/trust/release.pub \
  --handoff-pub /approved/scratch/fixture/trust/handoff.pub \
  --handoff-key /approved/scratch/fixture/trust/handoff.key \
  --passphrase-file /approved/scratch/fixture/trust/handoff.pass
```

Parent must already exist on approved nonboot storage. The default limits remain 1 TiB ceiling and 64 GiB floor. Test keys are disposable and never production authority. `python3 scripts/benchmark_blocks.py` runs a local comparison with synthetic blocks. The benchmark uses file length, not allocated space, and warm-cache timing with tracemalloc enabled. See `evidence/block-adapter-benchmark.json`.

## Qualification boundaries and next increment

This is a working hosted fixture vertical, not a production installer or complete PHOENIX. The graph is evaluated on completion events within the signed plan; automatic discovery/synthesis of block maps, dynamic peer arrival, multi-root availability, network range fetch, alternate v2 locator selection, and automatic minimum/full orchestration remain outstanding. Raw and compressed input blocks materialize into portable canonical raw objects; recursive assembly currently retains intermediates and outputs. No zero-copy migration claim. `--progressive` applies to each ready signed node; it does not relax admission of a complete profile. Resource limits and metadata budgets are conservative, not proven under external writer races, ZFS or resource pressure. Real RAM, device I/O, network, energy control and fairness remain to qualify. The receiver is still loopback-only and resource probes remain capped at 16 MiB. No real regional data, external field clients, independent OS boot, succession, rollback across different releases or second-generation recovery is qualified. TADA feature growth remains frozen.

Next executable goal: bounded block maps/ranges for an authorised real resource above 16 MiB, progressive independent minimum installation prior to optional workload, then target server/client and restart/rollback qualification. Preserve both the original PR and all external inventory/snapshot evidence; no infrastructure modifications or cleanup.
