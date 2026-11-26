# Where each new number in Revision 3 comes from

All scripts are read-only and take the unpacked results bundle
(`FW_results_bundle_26Nov.tgz`, SHA-256 92f45a1b…8cbb) as their argument.
`out_*.txt` is the output of each script on that bundle.

| Manuscript item | Source |
|---|---|
| Table 2 (pacing cost: round time, throughput, spread, ratios, intervals) | `PAIRED_RESULTS.json` → `campaign`, computed by the predeclared `paired_analysis.py` in the run package |
| Table 2, "rounds needing recovery 0 of 5,000" | `PAIRED_RESULTS.json` → `campaign.recovery` |
| Table 3, selection shares, t-intervals, Wilcoxon/Holm, χ²(6)=5.67, V=0.024 | `paper_numbers.py` → `selection_share` (χ² p=0.46 computed separately in this session) |
| 12,655 rounds, 88,585 observations, 12,470 view 0 / 185 view 1 | `paper_numbers.py` → `correctness` (counts all finalised rounds, warm-up and stopping tails included) |
| No events inside paired measurement windows; 748 paired closures after measurement | `PAIRED_RESULTS.json` → `events_during_measurement`; `paired_event_phases.py` |
| 792 protocol rejections all stale TIMEOUT on withheld rounds; 91 duration closures after window | `duration_telemetry.py` |
| Resource maxima (queue 1.2%, RSS 1.6%, RAM ≥88%, disk ≥47% free) | `resources.py` |
| Table 4 and Fig. 4 (per-host stage medians) | `stages_per_host.py`; round column from `vdf_attribution.py` → `host_median_round_ms_over_blocks` |
| Correlation 0.46; range ratio ≈6% (median over blocks of range(host VDF medians)/range(host round medians)) | `vdf_attribution.py` → `per_block_corr_vdf_vs_round_across_hosts`, `median_ratio_vdf_spread_to_round_spread` |
| Record bytes (530,540; body 524,290; PC/FC ~2,170; y, π 514) | `record_bytes.py` (530,539 bytes without the newline; 530,540 = per-record increment between the 10- and 100-record bundles) |
| Table 5, Fig. 5, component shares | `VERIFICATION_COMPARISON.json`, `verification_table.txt` |
| Table 6 rates, primary outcomes, failed rules | `DURATION_RESULTS.json`, `duration_summary.txt` |
| Table 6 cycle trend / group deviation (secondary, pre-data) | `secondary_stability.py` from the hashed addendum; `duration_summary.txt` |
| Bin-origin sensitivity (−8% to +8%; medians −0.7% to +0.8%; 68–88% pass) — exploratory | `trend_offset.py` |
| Telemetry: 1,800/1,800 samples, 0 errors, gaps 0.96–1.05 s, 117 and 290 empty buckets — post hoc | `duration_telemetry.py` |
| W1024: 279–280 measured rounds, 37 withheld per run, all view 1 | `paper_numbers.py` → `w1024` |
| Table V and verification text (five-source ranges) | `verification_sources.py` on `virginia1.json` (= `VERIFICATION_COMPARISON.json`), `ireland.json`, `sydney.json`, `tokyo.json`, `mumbai.json`; output `out_verification_sources.txt`. Run log with exit codes: `VC_run.txt` |
