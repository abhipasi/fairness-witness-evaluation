# Pre-data addendum: secondary stability analysis for W1024

Written 26 November 2026, before any main duration run (`duration_main`) started.
The paired campaign was running; no main W1024 data existed.

## What does not change
The predeclared rules in `duration_analysis.py` (build `6cd90a5f…f978b`) remain the
primary analysis. The headline W1024 result is reported as "k of 5 planned runs met
the predeclared criteria", exactly as planned.

## Why a secondary analysis is added
W1024 withholds the view-zero proposal every 10 rounds, so the finalisation rate is
periodic with a cycle of about 64 s (measured in the pilot: about 4.3 s per normal
round plus about 21.7 s per withheld round). The primary rules bin the window into
60-s bins and 300-s sub-windows. These periods beat against the 64-s cycle, and each
60-s bin holds only about nine 1,024-payload rounds, so one round more or less moves
a bin by about 11%. Simulation with the pilot's round times shows that a perfectly
periodic, non-drifting run passes the primary trend rule only 40–90% of the time,
depending on phase and jitter. This was identified after the pilot and before the main
duration runs.

## Secondary rules (`secondary_stability.py`)
Per host, on its own clock; a run is stable only if all seven hosts pass.
- C0: at least 20 complete withholding cycles inside the window.
- C1: every 5 consecutive cycles is within ±10% of the host's cycle-aligned window rate.
- C2: |OLS slope of per-cycle rate × number of cycles| / mean ≤ 5%.
- C3: the primary resource and telemetry rules pass, unchanged.

In simulation, a stable run passes in 94–100% of cases across jitter levels, and a
gradual 10% slowdown across the window fails C2.

## Reporting
Both results are reported side by side, primary first. The secondary analysis does
not replace the primary result and is not used to exclude runs.
