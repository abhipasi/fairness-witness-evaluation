# Validation of the 22 November build

All checks below were run on one Linux machine (2 vCPU). None of them is a WAN measurement, and none
closes a reviewer comment. Raw outputs are in `Validation_Evidence_22Nov.zip`.

## Automated tests

| Environment | Command | Result |
|---|---|---|
| Linux, Python 3.12.3, cryptography 48.0.0, pytest 8.4.2, sympy 1.14.0 | `python -m pytest -q test_authenticated.py test_linked.py tests` | 138 passed (third pass) |
| Linux, Python 3.13.18, same packages | same | 138 passed (third pass) |

The tests include the original 93 (adjusted where formats changed) plus new tests for: tolerated
SSH status loss and its time limit; launch never retried; idempotent start retried; re-attachment after
a controller restart; labelled replacement of a failed arm with raw host files kept; reachability over
real loopback sockets and naming of a blocked direction; disk estimates; the W1024 plan schedule; one
common stop round; the write-once FINISH marker; collector rejection of missing or malformed event and
telemetry logs and of tampered duration accounting (window boundary, FINISH, stop round, rate, early
stop); the stability rules on synthetic flat, trending, gapped, disk-short and capacity-event hosts;
and a real two-block paired campaign through campaign-level analysis.

## End-to-end over real SSH (simulated hosts)

Seven SSH aliases on one machine, each with its own data directory and boot ID, strict host-key
checking, real `ssh`/`scp`, a real per-host virtual environment installed from `requirements.txt`.
This tests the software path, not AWS networking, firewalls, latency or regional placement.

| Check | Result |
|---|---|
| Original 12 November package: `deploy` | **Failed on all seven hosts**: `ModuleNotFoundError: No module named 'sympy'` |
| This build: deploy, preflight | Passed |
| `reach`, all 42 directed pairs | Passed |
| `reach` with Ireland's port blocked by a firewall rule | Failed as intended: "6 of 42 … Check the inbound TCP rule for the peer port on: ireland" |
| Paired campaign (2 blocks, 4 arms), controller killed with SIGKILL during the first arm, same command rerun | Re-attached to the running arm; all 4 arms validated; paired analysis validated |
| Paired campaign with one host's worker stopped mid-arm | Arm failed and named the host; rerun without the flag refused; rerun with `--replace-failed` archived attempt 1 with all seven hosts' raw files, ran `b00_paced_a2`, campaign validated, replacement listed in results |
| Fixed-duration W1024 run (shortened: 20 s warm-up, 60 s window, margin 10) | Cutoff at round 7 on all hosts; common stop round 17 delivered; round 9 proposal withheld and recovered in view 1; collection and stability report produced |
| Final build: deploy, preflight, reach, duration run, paired campaign | All validated (`FINAL_E2E_OK`) |

The shortened duration run is correctly reported as not stable: a 60-s window has no 300-s
sub-window and too few bins for the trend rule, and the harness disk had 9.9% free (<20%). Telemetry
coverage was 100% with a largest gap of 1.03 s.

## Second pass over real SSH (simulated hosts)

| Check | Result |
|---|---|
| Duration campaign, 2 planned runs, `--continue-after-failure`, Sydney's worker stopped mid-run in run 1 | Run 1 failed and was retained; run 2 started and validated; campaign state `complete_with_retained_failures`; `DURATION_RESULTS.json`: 2 planned, 1 first attempt validated, 1 failed, 0 replacements |
| `pilot_check.py` on that pilot | Failed, as it should: run 1 not validated; and the harness's shared disk could not hold the projected main campaign (≈36 GiB per worker, ≈250 GiB on the controller) |

The time projection from this harness (paired ≈19 h) is not representative: here seven VDF workers share
2 vCPUs, so a paced round took about 12 s against about 3.3 s on separate c5.xlarge hosts. Use the
projection printed from your own AWS pilot.

## Third pass over real SSH (simulated hosts)

| Check | Result |
|---|---|
| `run` on a main campaign without `--pilot` or `--pilot-acceptance` | Refused before any remote action |
| Duration pilot, Sydney stopped in run 1, `--continue-after-failure --pilot` | Run 1 failed; all seven hosts' raw files copied to `failed_remote_archives_attempt1/` (Sydney's archive contains its `error.txt` and `end.json`); run 2 validated |
| Main campaign given the real (failing) pilot report | Refused: "pilot acceptance report does not pass" |
| Main campaign on the pilot's own deployment, with a report whose pass flag and build were set by hand for the test | Refused before launch: remote run directory already exists |
| The same hand-bound report on a fresh deployment | Hostname, endpoint, build and rules binding accepted; campaign ran and validated |

The hand-edited report (marked `HARNESS_ONLY` in the evidence) exists only to exercise the main path here,
because this machine's shared disk cannot pass the disk projection. It is not a pilot result.

A defect found and fixed during this pass: when an attempt failed during launch, the preservation step
could copy a same-named directory belonging to another campaign. It now copies only hosts that this
attempt launched, and `run` refuses an existing remote run directory before launching anything.

## Measured sizes used for planning

On loopback, one round at 1,024 payloads moved about 29 MB between the seven hosts in total and used
about 2.2 MB of disk per host (journals and chain), plus about 54% of that again for the host-side
archive. These set the disk estimates and the traffic estimate in the runbook.

## Not tested here

Real AWS instances, security groups, cross-region latency and loss, EC2 instance types, EBS
throughput, multi-hour runs, and the full 1,800-s window. The pilot in the runbook exists for these.
