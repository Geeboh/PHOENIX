# PHOENIX | Recovery mandate and implementation plan

**Owner-approved mandate · 31 December 2026 · TADA · programme issue #2**

This is the approved engineering mandate. It does not itself change a release, authority, service or data. The acceptance tests are programme gates, not assertions that they have passed.

**Mandatory additions:** PHOENIX is TADA’s official installation method as well as its recovery method. The live dependency graph must be continuously evaluated down to independently verifiable blocks wherever possible. Vault consumers use stable logical identities and interchangeable representations; physical format changes must be transparent, without weakening verification or the conditions of rebirth.

## 1. What we have to be able to do

A community loses its TADA server, the Internet and the systems used to develop it. Someone has a PHOENIX stick, a spare machine and fragments of data. They should be able to boot, see what survived, recover a useful basic service, keep improving it as other devices arrive, and leave the community equipped to do the same thing again.

PHOENIX is the smallest independently useful embodiment of TADA Actual. Its mandate is to preserve and recover the **capacity to operate, reconstruct and recover again**. Its first useful contribution may be a single storage device, a communications link, a recovery console or a working TADA Core. Its success is measured in capabilities restored, time saved and recovery options preserved.

The recovery environment and the TADA receiver can ship together. Their responsibilities stay distinct. The recovery engine is deterministic and resource-only. It needs no OMP, AI supervisor, development checkout, Git hosting, original OS, central catalogue or WAN at runtime. TADA code admits resources, installs, qualifies, activates and serves. Deliver the receiver as an independently usable part of the seed so there is no circular dependency on an existing TADA installation.

## 2. Four outcomes that must stay distinct

| Outcome | What a user can rely on | What may still be missing |
|---|---|---|
| A useful PHOENIX | Offline guidance, diagnostics, recovery state, discovery and a way to offer approved capacity or recover data | A complete server, a network or old credentials |
| A fresh TADA Actual | A complete, independently operable minimum TADA in a new domain, with fresh identity, local administration and a proven client operation | Any old identity, private records, endpoints or regional coverage |
| An authorised successor | The recovered operation can act within the established scope, with a recorded succession decision and controlled handling of a returning predecessor | Some historical data, modules or replicas |
| A recovered profile | Every mandatory dependency, configuration, permitted record, coverage requirement and end-user test for a named profile is accounted for | Other profiles and optional enhancements |

A new domain can become useful while succession remains unresolved. Possessing a file does not grant authority to serve it. Public foundational resources remain available for permitted sharing even if a device declines enrolment or transfer of control. A missing private key affects its protected scope. The USB's own authentication must still be respected. Redundant ways to boot and recover authorised access belong in the design.

## 3. Protect the conditions of rebirth in normal operation

| Condition | What to keep | Failure drill |
|---|---|---|
| A way to execute | A small bootable, encrypted, passcode-protected recovery environment with its own OS, runtime, drivers for supported hardware, instructions, verifier, UI, receiver and known-good fallback. Maintain independently held copies. | Boot without the original host, installed runtime, WAN or first USB. Test a failed seed update and fallback. |
| A way to know what to build | Versioned, signed profiles with required and optional capabilities, trust roots, dependencies, exact object identities, chunk metadata, compatible software, recipes, regional scope, licensing, tests and resource limits. | Lose the working catalogue and recover the minimum profile and missing-item list from retained materials. |
| A way to trust and administer | Public verification material, separately protected optional regional recovery credentials, offline authorisation rules, key rotation, revocation, fresh identity and succession procedures. | Deny old authority. Recover a working new domain. Keep old secrets sealed. Reconcile a returning predecessor without conflicting authority. |
| Enough surviving information | Independently placed core reserves, unique records, configuration history and scarce sources. Retain prepared outputs where faster or safer than regenerating them. Store lineage for reproducible derivatives. | Lose a pool, a site or one critical supplier. Identify precisely what can be restored, regenerated or remains lost. |
| A way to keep progress | Portable checksummed records of durable chunks, recipes, attempts, failed reads, alternate locations, outstanding dependencies and handoff acknowledgements. Rebuildable indexes. | Remove power during acquisition, publication and transfer. Recover every committed unit and contain unfinished work. |
| A way to repeat recovery | A qualified process for producing and independently checking replacement media and core reserves. Do not clone privileged secrets or device ownership automatically. | Withdraw the original recovery kit. Use what the first successor preserved to recover a second blank target. |

Every recovery-readiness report should answer "If this device, pool, site, key holder or network disappeared now, what would we lose?" Rank sole copies of irreplaceable information and missing bootstrap dependencies above regenerable bulk outputs. An in-place reference saves space. It remains dependent on its source. Count independent failure domains, not paths, links or snapshots. Unknown dependencies and untested recovery routes remain visible.

## 4. The recovery cycle

**Prepare continuously → boot and make contact → deliver minimum useful service → fill capability and coverage gaps → restore resilience → repeat.** These describe outcomes. Work overlaps wherever dependencies permit.

1. **At boot**, unlock the selected recovery profile, start a local control surface, load surviving checkpoints and identify usable capabilities. A machine may stop here as a contributor to a healthy Actual. No forced installation.
2. **While discovery runs**, advertise approved capacity, look for surviving TADA instances, PHOENIX workers, Master Data Servers, the Vault, offline bundles and attached media. Prefer read-only inspection. Treat new input as untrusted until checked. Record both what a device can do and what parts are unreliable.
3. **Build a live dependency graph.** Match approved profiles to what has already survived. Keep several candidate locations per identity. Prefer a verified local object, then combine compatible partials or regenerate from approved inputs, and acquire missing units from permitted sources where useful. Choose according to time, reliability, cost and risk to unique data. Do not wait for a complete census.
4. **Recover selectively.** Stream usable data into the rebuild as soon as its independent requirements are met. For failing media, prioritise scarce data and easy reads, preserve the recovery map and return to difficult regions later. Where a source or format requires imaging first, preserve it. Do not repeatedly exhaust a fragile source when a healthy alternative exists.
5. **Deliver complete, independently testable units.** A separately authorised minimum profile may complete while a regional profile remains incomplete. A chunk can be used internally before a whole file is ready if the format and proof explicitly permit it. A route, map, guide or index can only be published for the scope actually qualified.
6. **Hand over once the receiver is ready.** PHOENIX offers an immutable description of the ready resources, required external dependencies, proof, limitations and outstanding work. TADA validates against its trust policy, stages a candidate, proves startup, client access, integrity, restart and rollback, then durably acknowledges responsibility. Recovering the old authority is a separate decision.
7. **Continue after handoff.** Hand over the remaining work by stable identity with an agreed owner for each task. PHOENIX can still contribute as a worker. If acknowledgement is lost, reconcile against durable state before repeating any action. If the receiver fails, continue recovery and retain the prior working target where available.
8. **Restore the next recovery path.** TADA Actual refreshes its core reserves and recovery materials. Every Master Data Server should be able to seed at least the offline core, even if its regional collection is partial. Test a second recovery without the original seed.

## 5. How aggressive execution should work

**Goal — maximise verified useful progress subject to hard survival limits.** A busy machine can be making no progress. Idle capacity with ready, safe, useful work demands an explanation.

- **Schedule the next ready unit.** Use independent tasks for discovery, block reading, transfer, proof, decoding, processing, durable publication and qualification. Out-of-order arrival is normal. Enforce ordering only for real prerequisites, consistency, trust and publication. A stalled link must not occupy a worker waiting on unrelated work.
- **Overlap the pipeline.** While one disk reads, a second can write, RAM can hold bounded work, CPUs can verify, accelerators can process supported tasks and independent links can supply different missing pieces. A slow link may be ideal for inventories or missing-block requests. Multiple workers should cooperate on disjoint work. Duplicate expensive effort only for a measured benefit such as rescuing a stalled last piece.
- **Make useful work win.** Protect the seed, operator control and critical services first. Prioritise imminent loss of unique data, work that unlocks the minimum service, then work that closes the largest useful gaps. Give slow background recovery a fair share. Replan when sources, hardware, demand or power change.
- **Admit work against real bottlenecks.** Budget CPU, RAM, scratch, device and pool I/O, link throughput, thermal headroom and energy independently. Reserve capacity for the OS, journal, recovery UI, pause/cancel, safe publication and co-tenants. Bound queues and in-flight bytes. Increase concurrency while useful throughput improves. Back off the congested path when latency, retries, memory pressure or queue depth rise. Keep independent paths moving.
- **Keep earned progress.** Tie work to the exact source version, chunk identity, recipe, parameters and producer version. Commit verified batches with their durability evidence. Restart from the last proven unit. Reuse applicable proof, check changed or uncertain units and retain independent checks at trust boundaries. A filename, matching size or unchanged timestamp alone cannot certify bytes.
- **Show what matters.** Keep a persistent one-page text dashboard showing usable services, blocked dependencies, active resources, remaining work, rates, pressure and reasons for idle capacity. Provide two-dimensional block maps with missing, partial, checking, verified, rejected and mixed states. Checking must preserve the previous valid progress. Distinguish received, verified, durable, admitted and serving. Do not invent a percentage or ETA when the total is unknown.

### A concrete recovery in Tasmania

A clean machine boots during a WAN outage. One surviving endpoint shares public material but declines regional control. A data server has part of the imagery. Another disk has patches of the missing coverage and several unique local records. The first machine advertises usable hardware and opens the recovery console. Local TADA Core starts as soon as its own complete package is ready. The endangered records are preserved while peers supply the missing blocks. Where the profile permits, coarse coverage becomes usable first and improves by region and zoom. Routing stays unavailable wherever the graph or boundary tests are incomplete. The operator can see which areas are usable. When the former Actual returns, its data and authority are reconciled separately.

## 6. Delivery order and proof

This is the approved order of demonstrations. Investigation and independent work can proceed concurrently. Each increment should leave a runnable, reversible result. Keep the six existing module descriptions as recovery inputs and test subjects. Defer new TADA product features until the agreed reconstruction and handoff gates pass.

| Step | Deliverable and proof required to move forward |
|---|---|
| 0. Agree on the minimum | Freeze a short list of indispensable capabilities for the seed, fresh Core and chosen regional profile. Define a first client task and a loss scenario. Set baseline measurements on nominated hardware. Decide how identity and succession are authorised. |
| 1. Establish the baseline | Preserve GitGuard and the canonical checkouts. Run the isolated rehearsal on approved data storage. Match the six core declarations against the existing completed inventory. Identify missing proof, sole copies and unsupported recipes. Preserve the boot comparison and snapshot evidence. Schedule cleanup separately when safe. |
| 2. Prove the first real recovery | Package one benign, specifically authorised real resource, its exact dependencies and the minimum receiver. Use a real resource above the current 16 MiB test limit. Demonstrate an offline cold start, usable result, restart and rollback without developer tools. Declare missing optional work honestly. |
| 3. Break it deliberately | Provide two partial sources, one corrupt copy, a disconnected optional root and an interrupted transfer. Verify the exact result after restart, no duplicate accepted work, a minimum service before full completion and a clear missing list. Kill the writer at durability and handoff boundaries. |
| 4. Qualify concurrency | Run the same workload under CPU, storage, network and memory pressure. Show ready independent work continues, control stays responsive, no reserve is crossed and throughput improves or a measured bottleneck explains why. Test low-resource and high-resource hosts. |
| 5. Prove field operation | Boot independent media on supported blank hardware with no preinstalled toolchain. Qualify the receiver on an isolated server-585 target and prove authenticated access from client-586, restart, rollback and recovery from actual storage. A container rehearsal cannot certify physical boot. |
| 6. Prove the agreed complete profile | Recover all required resources for the six named capabilities, document exact coverage and rights, prove installed behaviour with independently agreed acceptance cases, and rehearse loss of the old operator domain, conflicting histories and the previous Actual returning. Leave unproved capabilities visibly incomplete. |
| 7. Prove the next generation | Remove the original host, checkout, catalogue and first recovery medium. Use replacement recovery materials and independent surviving stores to reconstruct a second clean target. Demonstrate explicit succession or fresh identity as intended, review the evidence and obtain owner acceptance before expanding TADA. |

**Track** time to first useful contribution, first working client operation, complete minimum handoff, declared regional coverage and renewed recovery readiness. Also record unique data saved, redundant bytes read or moved, work repeated after interruption, peak memory/scratch, operator latency and each period of resource starvation. Set numerical targets from the baseline and operating needs, then lock them before declaring a performance win.

## 7. How we avoid repeating the previous cycle

- Maintain one release identity and one recovery plan per declared scope, including the evidence for every decision. Make indexes replaceable and progress portable across compatible versions. Preserve the last working generation.
- Keep one demonstrable user outcome in focus. Parallelise independent work within it. A new subsystem must solve a measured problem in that demonstration. Do not add a supervisor to restart a broken scheduler or create a fresh release merely to repeat completed work.
- Use the same recovery mechanisms for clean builds, repairs and catastrophe exercises. Deliberately remove the conveniences of the development environment. For each failure, preserve evidence, add a repeatable negative case and fix the failed guarantee.
- Keep Proxmox Actual for infrastructure maintenance. Use agentic for engineering, isolated target paths on 585 and a real client on 586. Keep ATHENA experimental methods off the critical path until independently qualified. Advanced component salvage, unusual links and hardware diversity can grow behind the same capability interface.
- A successful rehearsal is evidence for exactly its tested scope. Never promote a fixture pass to a field claim.

### Current baseline

The reviewed candidate is [PHOENIX 75b1d66](https://github.com/Geeboh/PHOENIX/commit/75b1d66bf30ae89cad58cc296e9ec6382fc94d75). It demonstrates signed portable and in-place local handoffs with synthetic resources. The scheduler can run ready nodes concurrently, but current capacity admission and completion still apply to an entire plan. One missing inventory root, a bad first locator, a mid-object interruption or a resource above the receiver's probe limit can defeat the intended workflow. The test receiver is limited to loopback. These are the first gaps to close.

Completed metadata-only inventories, exact redundant-release comparison and held snapshot/restoration evidence are retained outside this public source repository. Boot removal is deferred until a safe offline maintenance window. Keep that infrastructure task separate from the design work.

### Minimum and authority acceptance criteria

1. What must the first person on a separate client be able to do before the core is called useful? For the first exercise, the client should reach a local service, read a verified offline guide, see coverage and gaps, and let an authenticated operator administer recovery through a restart.
2. Which capabilities are required for a complete *regional* handoff, and which may improve progressively? Start with the six existing Tasmanian capabilities and explicit boundaries on each.
3. Who can confer continuity of the previous authority when disconnected? Let new domains operate independently. Old authority and private data require their own valid recovery path. Where continuity is uncertain, preserve evidence and continue permitted service.

**Basis for discussion.** Earlier TADA design notes on progressive hardware use and public foundational recovery, the original recovery and succession ideas in the TADA design roadmap, the later resource-only engine decision, the supplied host results and the reviewed PHOENIX source. This draft treats the current instruction to put PHOENIX first as superseding the roadmap's original deferral.
