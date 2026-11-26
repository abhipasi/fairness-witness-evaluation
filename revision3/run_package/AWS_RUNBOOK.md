# AWS runbook — one launch day (hardened package, 22 November 2026)

This package coordinates seven **existing** Linux hosts over OpenSSH. It never creates, stops or
terminates EC2 instances, changes security groups or needs AWS keys. You do those things in the AWS
console. Everything below is new evidence on a **seven-voter** deployment (n=7, f=2, q=5). It does
not repair or extend the historical n=48 campaigns.

What you will produce in one day:

| Campaign | Runs | Purpose |
|---|---|---|
| Pilot (paired 2 blocks + one short W1024) | 5 runs | prove SSH, ports, disk, timing against a predeclared gate; **not evidence** |
| Paired pacing contrast | 20 blocks = 40 arms, 20 warm-up + 250 measured rounds each | Reviewer 2: pacing cost on the corrected adapter; Reviewer 1: view-zero spread (new data) |
| Fixed-duration W1024 | 5 planned runs: 300 s warm-up + 1,800 s window | Reviewer 2: the failed W1024 windows, as a self-contained n=7 campaign |
| Verification comparison | local, after the campaign, no AWS | Reviewer 2: full-history versus checkpointed verification, cryptographic work versus serialisation |

"Low" means T=1000. It still evaluates the VDF; it is low-delay, not unpaced.

## 0. Before you touch AWS

* AWS Budgets: create a monthly cost budget with alerts at **USD 60 and 90**.
* Expected cost if everything is terminated the same day: roughly **USD 50–70**. Compute is about
  half; inter-region data transfer is the rest. Measured on loopback, one round at 1,024 payloads moves
  about **29 MB** between the seven hosts in total, so the full day moves roughly 350 GB. Check current
  EC2 and data-transfer prices for your regions; these figures are estimates, not quotes.
* Approximate run time: pilot 1–1.5 h, paired campaign 10–12 h, duration campaign 3.5–4 h, i.e. about
  15–17.5 h before set-up and any recovery. Plan for a long day or split it over two days (instances
  can keep running overnight; that costs compute but nothing else). `pilot_check.py` prints a
  projection from your own pilot timings.

## 1. Launch eight instances

| Slot | Region | Type | Disk |
|---|---|---|---|
| virginia1, virginia2, virginia3 | us-east-1 | c5.xlarge | 80 GB gp3 |
| ireland | eu-west-1 | c5.xlarge | 80 GB gp3 |
| tokyo | ap-northeast-1 | c5.xlarge | 80 GB gp3 |
| sydney | ap-southeast-2 | c5.xlarge | 80 GB gp3 |
| mumbai | ap-south-1 | c5.xlarge | 80 GB gp3 |
| **controller** | ap-south-1 (near you) | t3.medium | **400 GB** gp3 |

Ubuntu 24.04 LTS on all eight. Record every instance ID, region, AZ, AMI ID, type and volume size in
a text file: that is your placement evidence (the package can prove distinct machines, not location).

Why a cloud controller: a 12-hour run from a laptop on home internet is the most likely way to lose a
run. The controller holds all downloaded evidence (≈260 GB for the 40 paired arms plus ≈30 GB for the
duration runs; each arm is kept both as the raw host archive and unpacked).

Security groups (one per region):
* SSH (22) **only from the controller's public IP**.
* TCP **41000** from the public IPs of the other six workers.

Do not stop/start workers during the day: public IPs change on stop.

## 2. Controller set-up (on the controller, in `tmux`)

```bash
tmux new -s fw                       # reattach later with: tmux attach -t fw
sudo apt-get update && sudo apt-get install -y python3-venv unzip
unzip Fairness_Witness_AWS_Run_Package_22Nov_v3.zip -d pkg && cd pkg
python3 -m venv ~/venv && ~/venv/bin/pip install -r requirements.txt
~/venv/bin/python -m pytest -q test_authenticated.py test_linked.py tests      # expect 138 passed
```

Copy your seven private keys to `~/.ssh/` (`chmod 600`). Create `~/.ssh/config` with seven entries:

```text
Host fw-virginia1
    HostName <public IP>
    User ubuntu
    IdentityFile ~/.ssh/blockchain-key.pem
    IdentitiesOnly yes
```

(…repeat for fw-virginia2, fw-virginia3, fw-ireland, fw-tokyo, fw-sydney, fw-mumbai.)
Accept each host key once: `ssh -o StrictHostKeyChecking=accept-new fw-virginia1 true` (repeat for all
seven). The coordinator then uses strict host-key checking.

Copy `aws_inventory.example.json` to `inv_pilot.json` and `inv_main.json`. Put each worker's **public
IP** in `host`, keep `port: 41000`, and set different `remote_base` values, for example
`/home/ubuntu/fw_pilot` and `/home/ubuntu/fw_main`. A `remote_base` must not exist yet.

## 3. Deploy, preflight and reachability (pilot deployment)

```bash
P=~/venv/bin/python
$P aws_run.py --inventory inv_pilot.json deploy --out deploy_pilot
$P aws_run.py --inventory inv_pilot.json preflight --out preflight_pilot.json --min-free-gib 40
$P aws_run.py --inventory inv_pilot.json reach --out reach_pilot.json
```

`reach` binds port 41000 on every worker and exchanges a token across all **42 directed pairs**. If it
fails, it names the hosts, for example `Check the inbound TCP rule for the peer port on: ireland`. Fix
that security group and rerun `reach`. Do not start runs until it prints success.

## 4. Pilot (not evidence)

```bash
SEED=$(python3 -c "import secrets;print(secrets.token_hex(32))"); echo $SEED > pilot_seed.txt
$P aws_run.py --inventory inv_pilot.json prepare --campaign pilot --seed-hex $SEED --blocks 2 --batch 1024 --warmup 2 --measured 10
$P aws_run.py --inventory inv_pilot.json run --campaign pilot --limit-seconds 1800 --pilot
```

Duration pilot (also not evidence), same deployment:

```bash
$P aws_run.py --inventory inv_pilot.json prepare-duration --campaign pilot_dur --seed-hex $SEED --repetitions 1 --warmup-seconds 60 --window-seconds 300
$P aws_run.py --inventory inv_pilot.json run --campaign pilot_dur --limit-seconds 3600 --skip-reach --pilot
```

**Pilot acceptance gate (predeclared in `pilot_check.py`):**

```bash
$P pilot_check.py --paired pilot --duration pilot_dur --out PILOT_ACCEPTANCE.json
```

It passes only if all of these hold:

* the reachability check found 0 failed directions;
* every pilot arm is `validated` and replays;
* **0 unexpected recovery rounds**: in paired arms every round finalizes in view 0; in W1024 every
  round except the withheld ones (9, 19, 29, …) finalizes in view 0;
* every withheld W1024 round recovers (view ≥ 1);
* the September defect does not recur: 0 `capacity_exceeded` events in any phase, and inside every
  measurement interval 0 `peer_connection_closed`, 0 `send_retry`, 0 `envelope_rejected`, and (paired
  arms) 0 `protocol_rejected`;
* 0 `stop_barrier_timeout` events;
* telemetry inside each measurement: queues and future buffer < 80% of their limits, RSS < 70% of RAM,
  available RAM ≥ 20%, disk free never below 5 GiB; W1024 telemetry coverage ≥ 99% with no gap > 3 s;
* projected disk use of the main campaign leaves every worker ≥ 5 GiB and ≥ 20% free, and fits on the
  controller.

Both pilot campaigns must have been run with `--pilot`, and the duration pilot and seven-host preflight
records are mandatory: missing evidence fails the gate.

The thresholds are fixed in the build. If the pilot fails, diagnose it, fix it in a new versioned build,
redeploy and repeat the pilot. Do not relax a threshold after seeing the data. Send
`PILOT_ACCEPTANCE.json` to Claude before starting the main campaign.

**The gate is enforced by the software.** `run` refuses a main campaign unless it is given a passing
`PILOT_ACCEPTANCE.json` produced with the same build, the same acceptance rules, the same seven peer
endpoints and the same seven machines (hostnames). The report is copied into the campaign and bound to
it. A campaign started as a pilot can never be continued as a main campaign, or the reverse.

## 5. Main campaigns (fresh deployment, unchanged source)

```bash
$P aws_run.py --inventory inv_main.json deploy --out deploy_main
MSEED=$(python3 -c "import secrets;print(secrets.token_hex(32))"); echo $MSEED > main_seed.txt
$P aws_run.py --inventory inv_main.json prepare --campaign paired_main --seed-hex $MSEED --blocks 20 --batch 1024 --warmup 20 --measured 250
$P aws_run.py --inventory inv_main.json prepare-duration --campaign duration_main --seed-hex $MSEED
$P aws_run.py --inventory inv_main.json run --campaign paired_main --limit-seconds 7200 --min-free-gib 20 --pilot-acceptance PILOT_ACCEPTANCE.json
$P aws_run.py --inventory inv_main.json run --campaign duration_main --limit-seconds 7200 --skip-reach --continue-after-failure --pilot-acceptance PILOT_ACCEPTANCE.json
```

Duration attempts: all five planned runs are attempted once, in order. With `--continue-after-failure`
a failed run is kept as a failure and the next planned run starts; it is never rerun. The result is
reported as "k of 5 planned runs met the predeclared criteria". If you later decide to add a
replacement (`--replace-failed`, without `--continue-after-failure`), it is listed separately and is
never counted toward the five.

Record both seeds **before** running; they are part of the predeclared design. The paired and duration
campaigns can share one deployment because their run names differ.

The duration plan is frozen in `prepare-duration`: W1024 = 1,024 payloads with view-zero proposals
suppressed at global rounds 9, 19, 29, … (including warm-up), T=95,000, 300 s warm-up, 1,800 s window
starting at the next round start, only payloads finalized and persisted inside the window counted,
whole window as denominator. Stability rules are frozen in `duration_analysis.py` and its hash.

## 6. When something goes wrong

* **Controller or SSH drops mid-arm** (tmux closed, laptop asleep, network blip): run the **same**
  `run` command again. It re-attaches to the running arm. Workers keep going without the controller;
  a finished worker waits up to 30 min for STOP and then exits normally.
* **Short SSH failures** during an arm are tolerated for `--status-grace-seconds` (default 600 s).
  Idempotent steps (start, finish, stop, archive, download) are retried. Launch is never retried.
* **Any failed attempt** (paired or duration): before anything else, the coordinator stops the workers,
  waits for them to exit and copies every reachable host's raw files into
  `<run>/failed_remote_archives_attempt<k>/`, with `REMOTE_ARCHIVES.json` listing any host that could
  not be copied. This happens whether the campaign stops or continues.
* **An arm fails**: the campaign stops and keeps the failed attempt. Inspect
  `<arm>/AWS_ATTEMPT.json`, `<arm>/LAST_STATUSES.json` and, if needed,
  `$P aws_run.py --inventory inv_main.json recover --run <arm> --out failed_<arm>`. After fixing the
  cause, rerun with `--replace-failed`. The failed attempt is moved to `failed_attempts/` together with
  a raw copy of every host's files, recorded in `ATTEMPTS.jsonl`, and listed in the final results as a
  replaced attempt. Report it in the paper.
* **Disk**: before each arm the coordinator estimates the arm's size and refuses to launch if a worker
  would keep less than 5 GiB (duration arms: also less than 20% of the volume) or the controller lacks
  space. Grow the EBS volume online in the console if needed; record that change.

## 7. Verification comparison (after the campaign, on any machine, no AWS)

Run on one validated host folder from a paced arm, at several history lengths (a 1,024-payload record is
about 0.5 MB and the verifier's bundle cap is 64 MiB, so keep lengths ≤ 100):

```bash
$P verification_campaign.py --host-dir paired_main/b00_paced/hosts/virginia1 --lengths 10 30 100 --samples 15 --out VERIFICATION_COMPARISON.json
```

For each length it reports full replay, checkpoint creation, checkpoint bootstrap plus suffix
verification at several positions, and a warm incremental update, each split into VDF, Ed25519,
JSON/canonical encoding, hex and other work, with uninstrumented timings alongside. The trust model
(what the checkpoint holds, who must have verified its prefix, which records it skips) is written into
the report. Run it on the controller before terminating it, or later on your own computer from the
archived evidence.

## 8. Before you terminate anything

1. Confirm the final states:
   * `paired_main/AWS_STATUS.json` and `paired_main/PAIRED_STATUS.json` say `validated`;
   * `duration_main/AWS_STATUS.json` says `validated` **or** `complete_with_retained_failures`. The second
     is a correct outcome, not a problem to fix. Accept it only if `duration_main/DURATION_RESULTS.json`
     shows `planned_repetitions: 5` with `first_attempts_not_run: 0`, and every failed run has a
     `failed_remote_archives_attempt1/REMOTE_ARCHIVES.json` (check which hosts, if any, were not copied).
     Do not add replacements just to get a fully green status.
2. Make **two** copies off the controller, for example:
   `tar czf fw_evidence.tgz paired_main duration_main pilot* deploy_* reach_* preflight_* *_seed.txt`,
   then download it to your E: drive (`scp`) **and** upload it to S3 or your Zenodo draft.
3. Check that both copies open and match: `sha256sum fw_evidence.tgz` on both sides.
4. Only then terminate all eight instances and delete their volumes and any snapshots.

## 9. What to send Claude

`PAIRED_RESULTS.json`, `DURATION_RESULTS.json`, every `DURATION_STABILITY.json`, `ATTEMPTS.jsonl`
if it exists, `PILOT_ACCEPTANCE.json`, `VERIFICATION_COMPARISON.json`, your instance record from step 1, and the pilot notes. The raw campaign folders stay in
your two archive copies.

## Limits to state in the paper

* Seven voters, one per host; one operator; public deterministic research keys; single-party RSA setup.
* Timings, telemetry and event logs are written by the hosts themselves and cannot be authenticated by
  the collector; they are archived and hashed immediately after each run.
* The W1024 result is "k of 5 planned n=7 runs met the predeclared criteria", not a general reliability
  guarantee, and it is not interchangeable with the historical n=48 runs.
* The view-zero spread comes from this new campaign; the original paced-arm journals were not retained.
