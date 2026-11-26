# Local implementation validation

Date: 11 November 2026

**Local milestone passed.** This report does not establish WAN performance, unrestricted liveness, production security, or reviewer acceptance.

## Executed checks

- 74 tests passed in the final suite (pytest XML and log included in evidence).
- All 14 submitted core files retain their original SHA-256 values.
- Every final smoke-run host recorded the same source manifest as the delivered Python/configuration build.
- TCP regressions exercised reconnect, duplicate retransmission, session rejection and message-ID substitution.
- Checkpoint regressions exercised valid equivalence, pin/anchor/height/next-input/descriptor substitutions, rollback floor, bad proof/signature/body, skipped/reordered records and wrong requested round.
- Collection regressions rejected missing hosts, failures, bad timestamps/signatures, changed source manifests, false rates and wrong heads.

## Seven-process smoke runs

All three runs used seven distinct TCP processes on this one Windows computer. Geographic labels were logical slots, not real regions. Each run had one warm-up and three measured rounds. Each host had exactly one active voting identity; n=7, f=2, q=5.

| Run | T | Payloads/block | Outcome |
|---|---:|---:|---|
| low_b1024 | 1000 | 1024 | All seven histories verified and agreed; view-zero counts [3], recovery counts [0] per host |
| paced_b1024 | 95000 | 1024 | All seven histories verified and agreed; view-zero counts [3], recovery counts [0] per host |
| withholding | 1000 | 2 | All seven histories verified and agreed; view-zero counts [1], recovery counts [2] per host |

The earlier loopback attempt blocked by the environment was retained in the workspace as a failed attempt. After network permission was granted, TCP regression tests and new smoke attempts passed. It was not included in accepted scientific results. These are short engineering checks; no stability or capacity claim follows.

## Verifier measurement check

The benchmark used a four-record bundle exported from the final seven-validator paced smoke run. Each path had 30 uninstrumented measurements and 30 instrumented measurements. Every output agreed with full replay. The single-process repeated calls are technical repeats on this computer; cache state and instrumentation overhead matter.

| Path | Uninstrumented median (ms) | Instrumented median (ms) |
|---|---:|---:|
| full_replay | 158.588 | 174.927 |
| checkpoint_at_1 | 114.126 | 129.981 |
| checkpoint_at_3 | 39.343 | 44.950 |
| incremental_warm | 35.452 | 40.234 |

The JSON report retains every sample and exclusive timing categories. Checkpoint creation/verification of the omitted prefix is outside checkpoint-bootstrap timing and must be paid elsewhere or replaced by explicit external trust. Warm incremental state is prepared outside its update timer. Neither path is a free equivalent to trustless genesis replay.

## Remaining work

- Linux and actual seven-host WAN validation, complete remote collection and matched paired campaign.
- Fixed-duration/resource-telemetry integration and the two planned W1024 duration validations.
- Longer histories and intended-hardware measurements for paper figures.
- Manuscript/reviewer-response updates and complete published artifacts.

No AWS resources were launched. The original repository ZIP and Zenodo archives were not modified.
