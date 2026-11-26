# Changes of 22 November 2026 (hardening for one AWS launch day)

Starting point: `Fairness_Witness_AWS_Run_Package.zip` of 12 November 2026
The 14 files under `code/` are unchanged byte for byte. `transport.py` intentionally no longer matches
its entry in `UPSTREAM_SHA256.json` (two named limits and one explicit capacity event were added); that
file still records the upstream origin.

## Fixed

* **Missing dependency.** `code/production_vdf.py` imports `sympy`, but `requirements.txt` did not list
  it, so `deploy` failed on every clean Linux host. Added `sympy==1.14.0` and `mpmath==1.3.0`.

## Coordinator (`aws_run.py`, `remote_agent.py`)

* Status polling tolerates unreachable hosts for `--status-grace-seconds` (default 600 s) instead of
  aborting the arm on the first SSH failure.
* Idempotent steps (start, finish, stop, archive, download) are retried; launch is never retried.
* Re-attachment: if the controller dies after START, running the same `run` command re-attaches to the
  live arm (states `started`, `finishing`, `stopping`, `collecting`).
* Failed arms are never rerun silently. `--replace-failed` moves the failed attempt to
  `failed_attempts/`, copies every host's raw files beside it, logs it in `ATTEMPTS.jsonl`, and runs a
  labelled new attempt under a new remote name (`<arm>_a2`, …). Final results list replaced attempts.
* New `reach` command (also run automatically before the first launch): all 42 directed peer
  connections must exchange a token on the real ports; failures name the host whose inbound rule is
  missing.
* Per-arm disk estimate before launch for every worker and the controller. Duration arms also keep the
  20% headroom rule (`--duration-min-free-fraction`).
* Failure messages name the failing host; the full statuses are written to `LAST_STATUSES.json`.

## Worker and transport

* Fixed-duration mode (`worker.py`, `configuration.py`): local warm-up by time; a fixed window starting
  at the next round start; only rounds finalized and persisted inside the window count; the whole
  window is the denominator. After its cutoff each host keeps voting until the coordinator writes one
  common stop round (`hosts/FINISH`, write-once).
* 1 Hz telemetry per worker (`telemetry.jsonl`): RSS, RAM, disk, inbound/outbound queue depth and
  future-message buffer against their limits.
* Explicit `capacity_exceeded` events for a full inbound queue and future-buffer overflow (previously
  logged as an ordinary connection closure). Limits themselves are unchanged.
* A finished worker waits up to 30 min (previously 3 min) for STOP and then exits normally, logging
  `stop_barrier_timeout`, so a lost controller no longer invalidates completed records.

## Evidence and analysis

* Collector requires `events.jsonl` and `telemetry.jsonl`, reports event counts before, during and
  after each host's measurement interval, summarises telemetry, and validates duration accounting
  (warm-up anchor, window boundaries, stop round, FINISH marker, rate).
* `paired_analysis.py` adds campaign-level statistics with the paired block as the unit: lowest-host
  throughput and median round latency per arm, paced−low differences, geometric-mean ratios (log
  scale), view-zero between-host spread, recovery frequency and event counts.
* New `duration_analysis.py`: the predeclared stability rules (sub-windows ±10%, trend ≤5%,
  resources, telemetry coverage, artefact validity) frozen in source; per-run reports only, no
  multi-run stability claim.
* `prepare-duration`: W1024 = 1,024 payloads, view-zero proposals withheld at rounds 9, 19, 29, …,
  T=95,000, 300 s warm-up, 1,800 s window, two repetitions by default.

## Unchanged limits

Seven voters on seven hosts, one operator, public deterministic keys, single-party RSA setup. Timings,
telemetry and event logs are host-reported and not authenticated. Local and loopback checks are
engineering evidence only.

## Second pass (22 November, after review of the handoff)

* **Duration campaign: five planned W1024 runs** by default (`prepare-duration --repetitions 5`).
  `--continue-after-failure` keeps a failed run as a failure and starts the next planned run; failed runs
  are never rerun in that mode. `DURATION_RESULTS.json` reports stable first attempts out of the planned
  repetitions as the primary figure; failed attempts count as not stable; any replacement is listed
  separately and never added to that figure.
* **Predeclared pilot gate** (`pilot_check.py`): exact thresholds fixed in the build (0 unexpected
  recovery rounds; every withheld round recovers; 0 capacity events; 0 connection closures, send retries
  and envelope rejections inside measurement; 0 protocol rejections in paired arms; 0 stop-barrier
  timeouts; telemetry, memory and disk limits; disk projection for the main campaign). Prints a time
  and disk projection from the pilot's own timings.
* **Verification comparison** (`verification_campaign.py`): full replay, checkpoint creation (which
  costs a full replay of its prefix), checkpoint bootstrap plus suffix verification at several
  positions, and warm incremental update, at several history lengths, each split into VDF, Ed25519,
  JSON/canonical, hex and other work, with uninstrumented timings. The trust model is written into the
  report.

## Third pass (22 November, after inspection of the v2 ZIPs)

* **Failed attempts keep their evidence immediately.** On any failure (launch, run or collection), the
  coordinator stops the workers, waits for them to exit, and copies every reachable host's raw files to
  `<run>/failed_remote_archives_attempt<k>/` with `REMOTE_ARCHIVES.json`, before continuing or stopping.
* **Pilot gate enforced in software.** `run` requires `--pilot` (the pilot itself) or
  `--pilot-acceptance` with a passing report bound to the same build, acceptance rules, peer endpoints and
  hostnames. Campaign role is fixed once started.
* **Pilot evidence mandatory.** `pilot_check.py` requires the duration pilot, both campaigns run with
  `--pilot`, and complete seven-host preflight records; missing evidence fails.
* **Profiler fix.** Every module-level alias of `authenticated.decode` is now timed as JSON work
  (previously checkpoint and incremental decoding fell into "other"). Decode calls are also counted
  separately (`json_decode`); a test fails if the alias fix is removed.
* Runbook: shutdown accepts `complete_with_retained_failures` under stated conditions; unzip name updated.
