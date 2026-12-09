# Aegis — Hybrid Network Detection & Response Platform

### A cybersecurity + machine-learning project: real-time intrusion detection on a virtualized attack lab

> **Status: 🚧 In active development.** Lab infrastructure complete; attack + reconnaissance capture done; full data pipeline (capture → flow extraction → merge → analysis) verified across 5 traffic categories; a working rate-limiting defense (fail2ban) deployed and tested, including a documented race-condition finding; class imbalance addressed; a rule-based baseline detector built and evaluated (90.9%); a first trained model built and honestly found not yet competitive, with the reason diagnosed. A FastAPI service, a static dashboard, a Docker image and CI (pytest on every push) are in place; more lab captures are the main thing left. Commits landing regularly.

A self-hosted **cybersecurity** platform for **Network Detection & Response (NDR)** — it watches live network traffic on an isolated lab, detects cyber attacks using both signature rules and machine learning, explains each alert, and can contain the threat. Built to learn **detection engineering, network security, threat detection, and applied ML/data science** end-to-end — on data I generate myself rather than a public benchmark.

**Domains:** Cybersecurity · Intrusion Detection & Prevention · Machine Learning · Data Science · Networking · MLOps

**Keywords:** cybersecurity, network security, intrusion detection system (IDS), intrusion prevention system (IPS), threat detection, SOC, SIEM concepts, anomaly detection, baseline detection, rule-based classification, MITRE ATT&CK, Suricata, packet analysis, packet capture, brute-force detection, dictionary attack, credential stuffing, port-scan detection, reconnaissance detection, rate limiting, fail2ban, SSH hardening, race condition, denial-of-service reaction time, machine learning, feature engineering, class imbalance, stratified sampling, XGBoost, Isolation Forest, FastAPI, Docker, Scapy, tcpdump, nmap, hydra, TCP/IP, virtualization, VirtualBox.

---

## The idea

Most student IDS projects train a classifier on an old public dataset (NSL-KDD, CIC-IDS), report 99% accuracy, and stop. Aegis is built differently:

- **Its own data.** A virtualized attack lab (attacker + victim VMs on an isolated network) generates real, labelled attack traffic — port scans, SSH brute-force — captured firsthand.
- **Hybrid detection.** A signature layer (Suricata) runs alongside an ML layer, so the project can answer the question every interviewer asks: *why not just use rules?*
- **Honest evaluation.** Per-class precision / recall / F1 and false-positive rate — not a single misleading accuracy number.
- **Adversarial testing.** Attempting to evade the detector, then hardening it.

---

## Architecture

```
Attack Lab (Attacker VM  →  Victim VM, isolated host-only network)
        │  mirrored traffic
        ▼
   Sensor: packet capture → flow feature extraction
        │
        ├─────────────┬───────────────────────────┐
        ▼             ▼                           ▼
   Suricata      ML engine                  Correlation
   (signatures)  • supervised classifier    → group into incidents
                 • anomaly detection         → map to MITRE ATT&CK
                 • SHAP explanations
        │
        ▼
   FastAPI service + storage  →  React dashboard (live alerts, contain action)
```

---

## Tech stack

| Layer | Tool |
|---|---|
| Traffic capture / flows | Python, Scapy, tcpdump |
| Attack simulation | nmap (reconnaissance), Hydra (dictionary attack) |
| Rate-limiting defense | fail2ban (SSH jail, log-based IP banning) |
| Signature IDS | Suricata |
| ML | XGBoost (classifier), Isolation Forest (anomaly), SHAP, MLflow |
| Backend | FastAPI |
| Storage | PostgreSQL / TimescaleDB |
| Frontend | React |
| Lab | VirtualBox, Ubuntu Server, netplan (static networking) |
| Ops | Docker Compose, GitHub Actions |

---

## Lab setup

- **Victim** (`192.168.56.10`) — Ubuntu Server running SSH and a web service; deliberately weak credentials to allow the brute-force demo.
- **Attacker** (`192.168.56.20`) — Ubuntu Server with `nmap`, `hydra`, and scanning tools.
- **Isolated host-only network** — no route to the internet or any real network, so all attack traffic stays contained.

All attacks are run only against machines I own, on an isolated network, for research and learning.

---

## Current data

Five labelled traffic categories, generated on the lab and processed through a self-built pipeline (`flows.py` → `merge.py` → `analyze.py`):

| Label | Flows | Avg packets | Avg bytes | Avg duration | Avg SYN | What it is |
|---|---|---|---|---|---|---|
| `attack` | 6 | 24.7 | 4,607 | 2.59s | 1.0 | SSH dictionary attack (Hydra), undefended, succeeds |
| `normal` | 2 | 2,696.0 | 285,844 | 100.28s | 1.0 | Legitimate SSH sessions |
| `portscan` | 1,002 | 2.0 | 128.2 | 0.00s | 1.0 | nmap reconnaissance scan |
| `background` | 1 | 3.0 | 537 | 6.00s | 0.0 | Incidental UDP broadcast (SSDP), kept separate from real traffic |
| `attack_blocked` | 4 | 39.5 | 6,438 | 57.58s | 1.0 | The same dictionary attack, this time defended by fail2ban mid-attempt |

**The categories are cleanly separable by eye** — normal sessions carry ~100x the packets and bytes of an attack flow and last ~40x longer; a port scan is the opposite extreme, with thousands of near-empty, sub-millisecond flows. `attack_blocked` is its own distinct shape again: more packets and ~22x the duration of a successful attack, because a firewall *drop* (vs. a clean rejection) causes the sender to retry and time out slowly rather than fail fast. This separation is the basis the first baseline detector will be built on before any ML is introduced.

**Known limitation, noted honestly:** the categories are imbalanced (1,002 portscan flows vs. single digits elsewhere), because a single scan naturally produces far more flows than a handful of login sessions. This will be addressed explicitly (subsampling / class weighting) before any model training, rather than treated as a hidden problem.

**Pipeline scripts** (`flows.py`, `merge.py`, `analyze.py`) are in this repo and reusable — feeding a new `.pcap` and a label through `flows.py` extends the dataset with no changes needed elsewhere.

**Evaluation scripts:** `evaluate.py` compares the rule baseline, a decision tree and a random forest on the same repeated stratified k-fold splits (mean ± std accuracy, macro-F1, per-class recall, summed confusion matrix). If `data/combined_flows.csv` is not present it runs on a clearly labelled synthetic dataset from `synthetic_data.py`, which only tests the code — real numbers need the real captures.

**Anomaly detection:** `anomaly.py` trains an Isolation Forest on `normal` flows only, so it can flag attacks it was never shown. False positives are counted with leave-one-out on held-out normal flows; every other class is scored only, never trained on. It also prints how much the results move with the `contamination` setting, which is shaky with so few normal sessions — on the synthetic data, 4 normal rows are not enough for it to separate anything, which is why more normal captures matter.

**API:** `train_and_save.py` trains the random forest once on all rows and saves it with joblib (`models/flow_model.joblib`, not committed). `uvicorn api.main:app` then serves `POST /analyze`, which takes a `.pcap` upload, runs it through `flows.py`, the `baseline.py` rules and the saved model, and returns every flow plus alerts as JSON (`high` when the rules and the model agree, `medium` when only one does), and `GET /health`. Without a saved model it runs on the rules alone and says so. A model trained on the synthetic dataset only proves the plumbing works.

**Dashboard:** with the service running, `http://127.0.0.1:8000/` serves a single static page (`api/static/index.html` + `app.js`, plain HTML and JavaScript, no build step). Upload a `.pcap` and it shows counts per predicted class, per rule and per alert severity, and a flows table with each flow's predicted label, model confidence, the rule that fired and the alert severity (hover a severity for the reasons). It calls the same `/health` and `/analyze` endpoints as `curl`, so it adds no detection logic of its own. It is a stand-in for the React dashboard on the roadmap: it analyzes uploaded captures, not live traffic.

**Packaging:** the `Dockerfile` (python:3.11-slim) runs the API and dashboard with uvicorn as a non-root user, with a Docker healthcheck on `/health`. No model is baked into the image; mount `models/` to add one. `.github/workflows/tests.yml` runs on every push: the full pytest suite on Python 3.11, and a build of the Docker image that is started and checked for `/health` and the dashboard.

---

## How to run

Everything runs from the repo root. Python 3.11 is what CI and the Docker image use.

**1. Install and test**

```bash
pip install -r requirements.txt
pytest
```

**2. Turn captures into a dataset** (pcaps from the lab)

```bash
python flows.py captures/attack.pcap attack        # writes data/attack_flows.csv
python flows.py captures/normal.pcap normal        # one run per labelled capture
python merge.py                                    # data/*_flows.csv -> data/combined_flows.csv
python analyze.py                                  # per-label averages
python balance.py                                  # optional: data/balanced_flows.csv (portscan capped at 20)
```

**3. Evaluate**

```bash
python baseline.py                 # the hand-written rules on balanced_flows.csv
python evaluate.py                 # k-fold: rules vs decision tree vs random forest
python anomaly.py                  # Isolation Forest trained on normal flows only
```

Without `data/combined_flows.csv`, `evaluate.py` and `anomaly.py` fall back to the synthetic dataset and say so. Those numbers test the code, not Aegis.

**4. Run the service and dashboard**

```bash
python train_and_save.py                 # once: writes models/flow_model.joblib
uvicorn api.main:app --reload
curl -F "file=@capture.pcap" http://127.0.0.1:8000/analyze
```

Dashboard: `http://127.0.0.1:8000/` · API docs: `http://127.0.0.1:8000/docs`

**Or with Docker**

```bash
docker build -t aegis-ndr .
docker run --rm -p 8000:8000 aegis-ndr                                   # rules only
```

To add the model, train it with the image (so the scikit-learn version matches the one that will load it) and mount the folder:

```bash
mkdir -p models
docker run --rm -v "$PWD/data:/app/data:ro" -v "$PWD/models:/app/models" aegis-ndr python train_and_save.py
docker run --rm -p 8000:8000 -v "$PWD/models:/app/models:ro" aegis-ndr
```

(On Linux, `models/` must be writable by uid 1000, the container's user. If that is awkward, run `python train_and_save.py` on the host instead; the service prints a warning if the scikit-learn versions differ.)

`GET /health` shows whether a model was loaded and what it was trained on.

---

## Defense in action: fail2ban and a race-condition finding

Detection is only half the story — Aegis also tests a real, working prevention control against its own attack traffic, and documents where that control's assumptions break down.

**Setup.** [fail2ban](https://github.com/fail2ban/fail2ban) watches the victim's SSH auth log (`/var/log/auth.log`) and bans a source IP after a configurable number of failed logins within a time window (`maxretry`, `findtime`), for a set duration (`bantime`). This is a standard, real-world SSH-hardening tool, configured here with an intentionally low `maxretry` (2–3) to make the effect observable within a short lab session.

**First result — the defense was bypassed.** Running the exact same Hydra dictionary attack from before (`hydra -l analyst -P password.txt ssh://192.168.56.10`), the attacker's IP *was* banned (`fail2ban-client status sshd` confirmed it) — but the attack still succeeded and returned the correct password. Hydra's default behaviour opens several login attempts in parallel (`~5 tasks`); fail2ban's ban decision (read log → count → issue a firewall rule) takes real time to execute, and the correct password happened to be reached before the ban was fully in place. **A threshold-based defense has a reaction time, and a sufficiently parallel attacker can race past it** — a known, real limitation of connection-counting defenses, reproduced here directly.

**Second result — controlled comparison.** Re-running the identical attack with Hydra forced to single-threaded (`-t 1`) removed the parallelism: fail2ban banned the attacker after 2 failed attempts, and the attack returned **`0 valid password found`** — fully blocked. Captured with `tcpdump`, this blocked run shows a distinct flow signature: attempts made after the ban carry ~1.8x the packets and ~22x the duration of a normal attempt, because the firewall *silently drops* packets rather than rejecting the connection, so the client hangs and retries before finally timing out. That difference is now the `attack_blocked` row in the dataset above — captured as data, not just observed.

**Why this matters for the project:** it's a controlled, reproducible demonstration that (a) prevention and detection are different problems with different failure modes, (b) a defense's effectiveness depends on the attacker's behaviour, not just the defender's threshold, and (c) that dependency is itself visible in network traffic — which is exactly the kind of signal a detection model should learn to use.

---

## Class imbalance and a first baseline detector

**Balancing the dataset.** `balance.py` reads `combined_flows.csv` and caps every label at 20 rows, randomly subsampling any category above that (only `portscan`, 1,002 → 20) while keeping every row of the rare categories intact. This produces `balanced_flows.csv` (33 rows) — a proportioned dataset for evaluation and future training — while `combined_flows.csv` stays untouched as the full, honest record described above.

**A rule-based baseline, before any ML.** `baseline.py` applies two hand-written thresholds — small-packet/near-zero-duration flows flagged as scan-like, moderate-packet/short-duration/low-byte flows flagged as bruteforce-like — and checks each prediction against the true label.

**Result: 90.9% overall accuracy (30/33)** — but the per-class breakdown is the real finding, not the headline number:

| Label | Correct | Accuracy |
|---|---|---|
| `attack` | 6/6 | 100% |
| `normal` | 2/2 | 100% |
| `portscan` | 20/20 | 100% |
| `background` | 0/1 | **0%** |
| `attack_blocked` | 2/4 | **50%** |

The two simple thresholds perfectly separate the "textbook" categories they were designed around, but fail exactly where nuance appears: they cannot distinguish a tiny background broadcast from a low-volume attack (both are small and brief), and they miss the half of `attack_blocked` flows that hang for 50+ seconds after the firewall drop — far outside either rule's duration window. **This baseline, and its two documented failure modes, is the number and the gap any future ML model needs to beat and close.**

---

## First trained model — an honest negative result

Before claiming any "ML beats the baseline" headline, the model has to actually earn it. It didn't, and the reason why is itself the useful finding.

**Setup.** `train.py` trains a shallow `DecisionTreeClassifier` (scikit-learn, `max_depth=3`) on `balanced_flows.csv`, using packets, bytes, duration, and SYN count as features, with a 70/30 train/test split.

**A real constraint hit immediately:** `train_test_split`'s `stratify` option — which guarantees every class appears in both the train and test sets — fails outright here, because `background` has exactly 1 example. You cannot stratify a class that can't be split into two non-empty groups. Stratification was dropped for this run, which is itself a limitation worth stating rather than hiding.

**Result: 80% test accuracy — but this number is worse than it looks.** The 10-row test split happened to contain 7 `portscan` rows; a model that predicted "portscan" for everything, with zero learning, would already score 70% by chance. The model's 80% is barely above that floor. The per-class report makes the real story clear:

| Label | Precision | Recall | F1 | Test rows |
|---|---|---|---|---|
| `portscan` | 0.88 | 1.00 | 0.93 | 7 |
| `attack` | 0.50 | 1.00 | 0.67 | 1 |
| `attack_blocked` | 0.00 | 0.00 | 0.00 | 1 |
| `background` | 0.00 | 0.00 | 0.00 | 1 |

The model correctly learned `portscan` (the one category with abundant examples) and **completely failed on `attack_blocked` and `background`** — both scored 0.00 across the board, each represented by exactly one test row. This mirrors the baseline detector's own weak spots almost exactly, but for a more fundamental reason: **a model cannot learn a pattern from one example.** The learned tree (`export_text`) shows this plainly — it rediscovered `packets` as the dominant split (echoing the hand-written baseline's own first rule), but had nowhere near enough `background`/`attack_blocked`/`normal` examples to carve out reliable boundaries for them.

**Honest conclusion: at 33 total rows, this dataset does not yet contain enough of the rare classes for a trained model to beat the hand-written baseline.** This is a data-volume problem, not a model-choice problem — the fix is capturing more `normal`, `background`, and `attack_blocked` sessions before re-training, not switching algorithms.

**Follow-up: more data narrowed but did not close the gap, and exposed a second problem — evaluation instability.** After capturing additional `normal` and `attack_blocked` sessions (36 rows total), a single re-run swung from 80% to 64% to 82% across three different `random_state` values with no other change. Running 10 different seeds confirmed why: accuracy ranged from **72.7% to 90.9%** (a 18.2-point spread) around a mean of ~82%, purely from which rows happened to land in the test split each time.

| Seed | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |
|---|---|---|---|---|---|---|---|---|---|---|
| Accuracy | 81.8% | 81.8% | 90.9% | 90.9% | 90.9% | 72.7% | 81.8% | 72.7% | 90.9% | 81.8% |

**A single-run accuracy number is not trustworthy at this dataset size — the honest result is the distribution, not any one seed.** This is a real, well-known problem (variance from small test sets), reproduced and measured here rather than accepted on faith. The fix is the same as before — more data, particularly in the still-thin `background` (1 row) and `attack`/`attack_blocked` boundary — plus, once volume allows, k-fold cross-validation instead of a single train/test split.

---

## What's left: lab work only I can do

The code side is in place; these need the VMs and new captures, and no script can do them for me:

- Capture more `background` traffic (still 1 flow, so it is excluded from k-fold) and more `normal` and `attack_blocked` sessions
- Re-extract the existing pcaps with the current `flows.py`, so the dataset has the richer columns (direction, size and timing stats, FIN/RST)
- Re-run `evaluate.py` and `anomaly.py` on the real data and record those numbers here
- Write Suricata signatures for the scan and brute-force traffic, and compare them with the baseline and fail2ban
- Adversarial testing: slow the scan down, spread brute-force attempts out over time, and see what each detector misses

---

## Roadmap

- [x] Build isolated attack lab (attacker + victim VMs with static IPs)
- [x] Generate and capture labeled traffic (port scans, SSH brute-force)
- [x] Extract flow-level features (packets, bytes, duration, SYN count)
- [x] Make the pipeline reusable and tested: `extract_flows()` + CLI in `flows.py`, glob-based `merge.py`, pytest suite on synthetic pcaps
- [x] Add richer flow features: destination port, per-direction packets/bytes, packet-size and inter-arrival-time mean/std, FIN/RST counts
- [x] Exploratory analysis across attack, normal, and reconnaissance traffic
- [x] Deploy a working rate-limiting defense (fail2ban) and test it against real attack traffic
- [x] Document a defense-evasion finding (parallel attack vs. threshold-based ban) with reproducible before/after data
- [x] Address class imbalance before model training
- [x] Implement a rule-based baseline detector and evaluate per-class (90.9% overall; documented failure modes)
- [x] Train a first ML model and evaluate honestly against the baseline (decision tree, 80% — not yet competitive; diagnosed as a data-volume gap, not a model problem)
- [x] Capture more `normal` and `attack_blocked` sessions, re-evaluate, and discover a second issue: 10-seed accuracy ranges 72.7%–90.9% (evaluation instability from too little data)
- [x] Replace the single train/test split with repeated stratified k-fold (`evaluate.py`): baseline vs decision tree vs random forest on the same folds, mean ± std accuracy, macro-F1, per-class recall, summed confusion matrix
- [x] Add an unsupervised anomaly detector (`anomaly.py`): Isolation Forest trained on normal flows only, attack flows flagged vs false positives on held-out normal flows, contamination sensitivity shown
- [x] Build a FastAPI service (`api/`) for uploaded captures: `POST /analyze` returns per-flow rule + model predictions and alerts as JSON, `GET /health`; model trained and saved once with `train_and_save.py` (joblib)
- [x] Add a static dashboard served by the API (`api/static/`): upload a pcap, see per-class counts and a flows table with predicted label, rule fired and alert severity
- [ ] Capture enough data for k-fold cross-validation to replace single-seed evaluation
- [ ] Capture more `background` traffic specifically (still 1 example)
- [ ] Implement signature detection using Suricata and compare with baseline/fail2ban
- [ ] Move to XGBoost + Isolation Forest once the dataset can support them
- [ ] Build FastAPI service for real-time traffic analysis and alert generation
- [ ] Develop React dashboard for visualization and live alerts
- [ ] Perform adversarial testing (evasion techniques) and improve detection robustness
- [x] Dockerize the service and document how to run it: `Dockerfile` (python:3.11-slim, uvicorn), GitHub Actions running pytest and a Docker build check on every push, "How to run" section
- [ ] Record a demo on real lab captures

---

## What this is and isn't

This is a **student-scale** learning project that uses production-relevant tools and honest methodology — not commercial production software. It runs on a two-VM lab, not a live enterprise network. The goal is to demonstrate real detection-engineering and applied-ML skills end-to-end, and to be able to explain every part of it.

---

*Author: Ankit Lahiri · built while learning, one honest commit at a time.*
