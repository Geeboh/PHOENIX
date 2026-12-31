# PHX-02/03: large-resource recovery and bounded serving

Extends issue #2 and PR #3 at 819f097707dc69055d1cf64f0a0db99221f2eeb1. No live source, target or host is changed.

## Working path

1. Read an explicitly approved local file and emit an **unsigned** candidate plan with source leaf pins (at most 4 MiB each) and a concat resource pin. No payload or block copies during description. The file must be larger than 16 MiB and at most 256 MiB. Provenance and licence are supplied by the operator; the tool does not establish rights. The owner reviews and release-signs the plan separately.
2. Supply candidate whole files as `--range-source resource-id=/approved/path/file` to reconstruction or `scripts/install_recover.py`. Offsets come from the validated signed concat DAG. Up to eight explicit file sources and 32 candidate locators per unique block are supported, partitioned among the supplied sources so repeated identical blocks cannot monopolise the alternative budget. Missing/corrupted ranges fall through to another verified candidate. No source writes or extra split-file seed are needed. Existing raw/encoded seeds and signed v2 references remain supported. Canonical raw block and reconstructed resource materialisation in store and target still occurs; this is not a zero-copy migration.
3. TADA independently verifies the full closure and expanded concatenated leaf stream against the signed resource digest **before target creation**. Unsupported monoliths, excessive maps and inconsistent leaf streams are refused. The independent candidate process verifies the installed map again.
4. An authenticated client requests an explicit inclusive closed range of at most 4 MiB. Each touched signed leaf is fully verified before the response is emitted. HTTP 206 carries exact Content-Range; invalid, multiple, absent and oversized ranges receive 416 for large resources. Corruption of a touched leaf yields 503, never a partial successful response. Unrelated valid blocks remain readable until subsequent full restart/qualification. Small resource API remains unchanged.
5. Candidate qualification downloads and hashes the entire resource via bounded ranges before activation. Full restart rechecks the installed closure.

## Preparing an actual resource

In the canonical PHOENIX checkout, use a previously reviewed signed base plan, explicitly chosen file and distinct output path on approved data storage:

```sh
python3 scripts/describe_resource.py \
  --base-plan /approved/base/plan.json \
  --base-signature /approved/base/plan.sig \
  --release-pub /approved/trust/release.pub \
  --source /approved/existing/resource.bin \
  --resource-id selected-resource --profile selected-local-profile \
  --provenance 'operator-recorded provenance' \
  --licence 'operator-verified licence' > /approved/new-profile/candidate.json
```

Never redirect to the source or existing plan. Review candidate scope and sign through the normal release-key process; no test keys for real data. The unified installer accepts the usual signed plan/trust options and one or more `--range-source selected-resource=/approved/existing/resource.bin` arguments. The base must pin the qualified new receiver, not the previous 16 MiB-limited build. Use isolated approved data-volume sibling target/store paths on agentic with normal capacity floors. Never run on the active target. Separately sign the exact minimum closure; no implicit partial-profile authority.

## Qualification and limits

Project-authored synthetic payloads, not real Tasmanian data. Tests abruptly terminate a writer after a durable leaf, remove the source, resume from retained blocks and alternative zlib representations, reconstruct a 20 MiB + 137 byte resource, install, read cross-block ranges, restart and independently hash the complete API stream. They reject corrupted bytes after startup, recover from complementary damaged whole files without modifying sources, refuse unsupported monolithic resources before creating the target, protect alternatives from repeated-block quota exhaustion, allow multiple resources with shared block identities, and drive the unified CLI using a read-only unsigned description followed by explicit fixture signing.

Benchmark: `python3 scripts/benchmark_ranges.py`; `evidence/range-benchmark.json` measures warm-cache local map construction and range reads, not ZFS or LAN throughput.

Limits: 256 MiB total large-resource qualification budget, 10,000 expanded leaves and 100,000 traversal visits per resource; 4 MiB maximum response. Loopback-only HTTP and existing 15-second qualification deadline remain. Aggregate connection/socket dwell limits, abrupt receiver interruption, real regional source selection, peer discovery, actual LAN pressure/security, update/rollback between different installed profiles, physical boot and succession remain unqualified. Canonical payload objects still materialise. No automatic source retirement, field qualification or merge authority. The actual host GitGuard gate remains required.
