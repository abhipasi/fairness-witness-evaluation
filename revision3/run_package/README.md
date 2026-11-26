# Fairness Witness revision 2 - local implementation package

This package implements the local engineering phase of the November 2026 revision plan. It is a research prototype, not production consensus software. The original submitted archives are preserved separately.

**22 November hardening:** see CHANGES_22NOV.md and the rewritten AWS_RUNBOOK.md. Adds the missing sympy dependency, retry-safe coordination with re-attachment, labelled replacement of failed arms, a 42-pair reachability check, disk estimates, per-host telemetry, and the fixed-duration W1024 runner with predeclared stability analysis. VALIDATION_22NOV.md lists what was and was not tested.

**12 November AWS extension:** See AWS_RUNBOOK.md for `aws_run.py`, the SSH coordinator for seven existing Linux hosts, and `remote_agent.py`, its bounded supervisor. Deployment/collection logic has local automated coverage; actual Linux/SSH and AWS validation remains pending. No provisioning is performed. LOCAL_VALIDATION.md describes the earlier baseline; see AWS_VALIDATION.md for the extension checks. The preparation-only workflow below remains available; the new coordinator supersedes the earlier statement that no remote coordinator is supplied.

## What changed

- The active deployment has **seven actual voting identities**, one per worker, with f=2 and q=5. All seven belong to the voting set. The historical 48-identity deployment is not relabelled.
- Supported pacing settings are T=1000 (low-delay, still a VDF) and T=95000 (paced). Values below the original MIN_T remain rejected.
- The TCP transport binds messages to an experiment session, ACKs after enqueue, handles bounded duplicate delivery and reconnects, and rejects message-ID substitutions. Cryptographic message validation remains in the original consensus core.
- The router validates envelopes before journalling, buffers bounded future-round traffic, ignores stale rounds and explicitly invalidates a run on capacity overflow. Expected protocol rejection is distinct from an unexpected worker failure.
- The collector requires all seven host records, checks source/plan provenance, verifies every linked record, reconciles timing and payload counts, and checks cross-host finality agreement. Missing or altered evidence causes failure, not an accepted partial result.
- A checkpoint verifier starts from an **externally pinned** checkpoint head and checks a nonempty suffix. Checkpoint creation verifies the prefix first. Warm incremental verification, full replay and checkpoint bootstrap are distinct measurements.
- Verifier instrumentation reports exclusive VDF verification, Ed25519 verification, JSON/canonical encoding, hex conversion and remaining work. Each instrumented measurement has a separate uninstrumented comparison. Instrumentation overhead is not hidden.
- Campaign preparation freezes paired seeds, order, both supported T settings, endpoint mapping and source hashes. The paired analysis resamples paired blocks, not individual rounds or replicas, and refuses incomplete arms.

The 14 files under `code/` retain their upstream bytes. Legacy 48-identity helpers in that directory remain for archival compatibility and inherited tests; the new executable entry points use `configuration.py`. `UPSTREAM_SHA256.json` identifies copied upstream files. `BUILD_SHA256.json` identifies the delivered build.

## Environment and setup

Validated on Windows with Python 3.13 (12 November) and on Linux with Python 3.12 and 3.13 (22 November); sympy is required by code/production_vdf.py. WAN validation is still required. Create a virtual environment in your chosen workspace and install:

```text
python -m pip install -r requirements.txt
python -m pytest -q test_authenticated.py test_linked.py tests
```

Run commands from this package's root. Local TCP permission is needed for transport tests. Tests must not be reported as passing if the environment blocks sockets; fix the environment and rerun rather than suppressing the failures.

## Seven-process local smoke tests

Use a new output directory for every attempt; existing directories are deliberately refused. All examples connect and bind only on loopback. Regional labels identify logical worker slots here, not actual geographic placement.

```text
python local_run.py --out runs/low --T 1000 --batch 1024 --rounds 3 --warmup 1 --timeout 20
python local_run.py --out runs/paced --T 95000 --batch 1024 --rounds 3 --warmup 1 --timeout 20
python local_run.py --out runs/recovery --T 1000 --batch 2 --rounds 3 --warmup 1 --timeout 1 --withhold-every 2
```

Each command launches seven hidden worker processes, waits for their readiness, starts them, waits for finality, drains/stops them, and validates the collected records. Failure records are retained. A rejected or failed attempt is not silently retried. The recovery command is an accelerated local test, not the scientific W1024 duration campaign.

Use `python collect.py runs/low` to revalidate a run. Consult **VALIDATION_STATUS.json** from the latest attempt together with COLLECTION.json. A previously produced collection report does not override a later failed validation. FILES_SHA256.json covers collected evidence after validation. LOCAL_RESULT.json is an additional descriptive label, not a required scientific input.

## Verifier comparison

The supplied validation evidence contains a generated seven-validator four-record bundle and its anchor pin. For a new bundle:

```text
python benchmark_verifier.py --bundle PATH_TO_BUNDLE --anchor-pin EXTERNALLY_TRUSTED_ANCHOR_SHA256 --out verifier_results.json --samples 30
```

The benchmark verifies the input and compares full replay, two checkpoint positions and a warm incremental update. It builds checkpoint pins from a verified prefix before timing. Checkpoint preparation and prior incremental synchronization are outside their respective timed calls, explicitly labelled in the output. Full replay provides the initial synchronization reference. No file I/O or durable-write latency is included in these verifier timers. The existing PersistentClient journal-restart path still replays history; it is not advertised as compact checkpoint recovery.

The profiler is single-threaded and refuses to run alongside another active Python profiler. JSON and hex work are measured separately; integer-byte conversion and general hashing are in the remaining-work bucket. Instrumented totals include instrumentation overhead. Warm repeated calls in one process are technical repeats, not independent hardware deployments.

## Preparing the later WAN campaign

`prepare_campaign.py` writes plans and host launch configurations only. It does not contact AWS, provision hosts, transfer files or start workers.

Supply seven ordered entries in hosts.json, in this order: virginia1, virginia2, virginia3, ireland, tokyo, sydney, mumbai. Each entry contains region, host and port. Use the intended real endpoints, not the example loopback ports. Freeze actual machine/storage choices separately before launch.

```text
python prepare_campaign.py --out campaign --hosts hosts.json --seed-hex YOUR_64_HEX_CHARACTER_PREDECLARED_MASTER_SEED --blocks 20 --batch 1024
```

It creates 20 paired blocks, 20 warm-up plus 250 measured rounds per arm, with T=1000 versus T=95000. The same pair seed and chain label are used in both arms; T legitimately changes the resulting VDF/leader sequence. Arm order alternates. Generated remote output paths default to `/tmp/fw-revision2`; relocate them to a properly sized persistent volume before freezing the launch package. The CLI does not perform disk provisioning or provide a production remote orchestrator.

For each remotely launched worker the command is `python worker.py --config launch_REGION.json`. The launch coordinator must create each machine's run-specific START marker only after all workers are ready, and its STOP marker only after all have completed. Workers need their entire consistent package and local filesystem paths. Copy all seven host trees, plan, plan pin and frozen source manifest into the prepared run directory before collection. The new aws_run.py coordinator implements this protocol; follow AWS_RUNBOOK.md and validate its pilot. The local coordinator is not cross-host orchestration.

Once every planned arm has complete validated evidence:

```text
python paired_analysis.py campaign
```

The analysis validates the campaign pin, every arm, matched parameters and source build. It emits per-host paired latency differences/ratios, throughput differences, block-bootstrap intervals and the descriptive all-round/view-zero run reports. It does not establish geographic fairness. Very small block counts are for engineering checks only; use the predeclared 20-block plan for the proposed experiment.

## Trust and interpretation limits

- Signing keys are deterministic public research fixtures. One active signing identity per worker does **not** establish secure independent key custody or seven independent operators. Do not claim production Byzantine tolerance from this deployment.
- The RSA parameters retain the single-party research setup. Factor erasure and production sequentiality are not established.
- A checkpoint pin must come from previously verified local state or an independently trusted channel. Reading the pin from the same untrusted payload is not authentication. The caller supplies a minimum height to detect rollback below its own trusted floor; this is not protection against loss of that trusted state.
- TCP envelope/session checks are not TLS or peer authentication. Protocol signatures authenticate evidence; this transport does not provide production network security or denial-of-service guarantees.
- Local seven-process smoke results are correctness checks on one computer. Their timing figures must not replace the manuscript's multi-region measurements.
- Tests do not prove general safety or unrestricted liveness. Existing recovery bounds remain.

## Still required before reviewer closure

1. Linux/isolated-host validation of the newly supplied seven-host launch/collection coordinator.
2. Complete matched WAN runs on the frozen build, preserving every attempt and all seven hosts' data.
3. Integration and validation of the fixed-duration runner/resource telemetry for the two 1,800-second W1024 windows. The current new worker is round-count based; it does not claim to have performed those windows.
4. Longer-history verifier measurements and any required cold-restart/durable-write measurements on the intended hardware.
5. Accurate manuscript/response updates and publication of a complete checked artifact. Historical missing data cannot be recovered by this code upgrade.

See LOCAL_VALIDATION.md and the accompanying evidence ZIP for checks actually executed. This is a tested local milestone, not a claim that the scientific revision or journal acceptance is complete.
