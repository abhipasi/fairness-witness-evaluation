# Fairness Witness — Experimental Evaluation

Code, evidence and analysis for the IEEE Access manuscript *Fairness Witness: Implementation and
Measurement of VDF-Paced Stake Selection with Full-History Verification* (A. A. Pasi, A. Dalvi,
N. More, S. Korde, I. N. A. Siddavatam).

**Archived release (cite this):** Zenodo, version `revision3-2026-11-26`,
DOI [10.5281/zenodo.22824834](https://doi.org/10.5281/zenodo.22824834).
This repository is the development copy; the Zenodo record is the fixed version the manuscript cites.

## Current evidence: `revision3/`

Everything reported in the revised manuscript comes from this folder (seven AWS hosts, one voting
identity per host, n = 7, f = 2, quorum 5).

| Folder | Contents |
|---|---|
| `revision3/run_package/` | The exact source and build used for every measurement (run package SHA-256 `6cd90a5f28be24be18e033cd45ad9f08387085456ca50a5953eb4289920f978b`): protocol core, worker, SSH coordinator, collector, predeclared analyses, pilot gate, tests and runbook. |
| `revision3/results/` | Results of the 25–26 November 2026 AWS campaigns: plans, seeds, per-host timings, events, telemetry and summaries for every run; `paired_main/PAIRED_RESULTS.json`, `duration_main/DURATION_RESULTS.json`, `VERIFICATION_COMPARISON.json`; both pilot reports. Unpacked from `FW_results_bundle_26Nov.tgz` (SHA-256 `92f45a1b2f194ebed7782409ae58a6423b7b6593ad892303a2da5aa8d2c08cbb`). |
| `revision3/analysis/` | Read-only scripts that produce each number in the manuscript, their outputs, and `TRACE.md`, which maps every table and figure to its source. |
| `revision3/w1024_addendum/` | The pre-data addendum defining the secondary, cycle-aligned duration analysis, with its hashes. |
| `revision3/validation_evidence/` | Validation of the build before launch (tests and simulated seven-host runs). |

### Reproducing a number

```
python3 revision3/analysis/stages_per_host.py revision3/results
```

`revision3/analysis/TRACE.md` says which script or result file supports each table and figure.

### Labels

* **Predeclared:** pilot gate rules, paired analysis, primary duration stability rules.
* **Pre-data addendum:** the secondary, cycle-aligned duration analysis, hashed before any main
  duration data existed.
* **Exploratory / post hoc:** the bin-origin sensitivity analysis (`trend_offset.py`) and the
  telemetry-spacing diagnosis (`duration_telemetry.py`).

### Not in this repository

* **One complete chain file** (`paired_main/b00_paced/hosts/virginia1/chain.jsonl`, 137 MB) is
  over GitHub's 100 MB file limit. It is inside `FW_results_bundle_26Nov.tgz` on Zenodo and is
  needed only to rerun the verification comparison.
* **Complete raw per-host records** (about 266 GiB) are in cold storage and available from the
  corresponding author on request. Their archive hashes are listed in the Zenodo README.
* **Credentials.** Validator keys are public deterministic research keys. No SSH or cloud
  credentials are included. The public IP addresses in the results belonged to AWS instances
  that have since been terminated.

## Earlier studies (not evidence for the revised manuscript)

The `stage*`, `comment16_novdf_baseline`, `stage_lightclient` and `witness_size_measurement`
folders and `MANUSCRIPT_EVIDENCE_INDEX.md` come from earlier revisions, run with 48 identities on
seven hosts. They are kept for the record but are not used as evidence in the revised manuscript,
with one labelled exception: the loopback fault-injection check (Section VII-G of the manuscript).

## Limits

This is a research prototype. The RSA-2048 modulus came from a single-party setup, so the delay
function's unknown-order and sequentiality properties hold only if that setup is trusted.
The results are engineering measurements, not security guarantees.

## Licence

Code: MIT. Data and documentation: CC BY 4.0. See `LICENSE`.

## Contact

Abhijeet A. Pasi, K J Somaiya School of Engineering, Somaiya Vidyavihar University, Mumbai —
abhijeet.pasi@somaiya.edu
