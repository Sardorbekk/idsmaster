# AI network attack detection: Week 1

## What is in this folder

| File / folder | What it is |
|---|---|
| `01_prepare_data.py` | Cleans the dataset |
| `02_train_models.py` | Teaches 3 AI models and compares them |
| `data/raw/` | Put the dataset CSV files here |
| `results/` | Charts and tables appear here (for your thesis) |
| `models/` | The trained AI is saved here |
| `venv/` | Python and all libraries (already installed) |

## Step 1. Download the dataset (you do this)

1. Open https://www.unb.ca/cic/datasets/ids-2017.html
2. Fill the short form at the bottom of the page, then download **MachineLearningCSV.zip** (about 230 MB).
3. Unzip it. Inside the `MachineLearningCVE` folder there are 8 CSV files.
4. Copy all 8 CSV files into `data/raw/`.

Or just tell Claude where you saved the zip file, and Claude will put the files in the right place.

## Step 2. Clean the data (about 2 minutes)

Open PowerShell in this folder and run:

```powershell
.\venv\Scripts\python.exe 01_prepare_data.py
```

## Step 3. Teach the AI (about 10–20 minutes)

```powershell
.\venv\Scripts\python.exe 02_train_models.py
```

For a quick test first (10% of data, about 1 minute):

```powershell
.\venv\Scripts\python.exe 02_train_models.py --fast
```

## Step 4. Look at the results

| File in `results/` | Use it in |
|---|---|
| `01_data_summary.txt` | Chapter 3: how the data was cleaned (numbers) |
| `01_class_distribution.png` | Chapter 3: how many examples of each attack |
| `01_correlation.png` | Chapter 3: feature analysis |
| `02_model_comparison.csv` / `.png` | Chapter 4: main results table |
| `02_confusion_*.png` | Chapter 4: which attacks each model recognizes |
| `02_report_*.txt` | Chapter 4: precision / recall / F1 for every attack type |
| `02_feature_importance.png` | Chapter 4: what the AI pays attention to |
| `02_learning_curve.png` | Chapter 4: proof that the neural network learns |

## The 8 classes

| Class | Original CIC-IDS2017 labels |
|---|---|
| Normal | BENIGN |
| DoS | DoS Hulk, GoldenEye, slowloris, Slowhttptest, Heartbleed |
| DDoS | DDoS |
| PortScan | PortScan |
| BruteForce | FTP-Patator, SSH-Patator |
| WebAttack | Web Attack: Brute Force, XSS, SQL Injection |
| Bot | Bot |
| Infiltration | Infiltration |

## What to write in the thesis (methodology, short version)

- Dataset: CIC-IDS2017 (Canadian Institute for Cybersecurity), 8 CSV files, about 2.8 million network flows.
- Cleaning: removed rows with NaN/Infinity, duplicate rows, constant columns, a duplicated column, and the destination port (to avoid data leakage).
- Classes: 15 labels grouped into 8 classes. At most 500,000 flows per class.
- Split: 70% training, 30% test, stratified (same class proportions in both).
- Feature selection: features with correlation above 0.98 to another feature were removed (decided on training data only).
- Class imbalance: rare attacks get higher weight (square root of balanced weights).
- Models: Random Forest (150 trees), XGBoost (400 trees, depth 10), neural network MLP (128 and 64 neurons).
- Metrics: accuracy, macro precision/recall/F1, detection rate, false alarm rate, speed.

## Week 2: proving the AI works

Run in this order (each uses the results of Week 1):

```powershell
.\venv\Scripts\python.exe 03_rules_vs_ai.py
```
```powershell
.\venv\Scripts\python.exe 04_zero_day_hybrid.py
```
```powershell
.\venv\Scripts\python.exe 05_explain_ai.py
```

| File in `results/` | What it shows | Use it in |
|---|---|---|
| `03_rules_vs_ai_tradeoff.png` | No fixed-rule setting comes close to the AI | Chapter 4: why AI is needed |
| `03_rules_vs_ai.png` / `.csv` | Detection per attack type, rules vs AI | Chapter 4 |
| `03_median_values_per_class.csv` | Attacks look normal on single features (why rules fail) | Chapter 4 discussion |
| `03_rule_thresholds.txt` | The exact rules used | Chapter 3 |
| `04_zero_day.png` / `.csv` | Unknown-attack test: XGBoost vs Autoencoder vs Hybrid | Chapter 4: main scientific result |
| `04_autoencoder_error.png` | Autoencoder rebuilds normal traffic well, attacks badly | Chapter 3/4 |
| `04_autoencoder_learning_curve.png` | Autoencoder learning curve | Chapter 4 |
| `04_final_hybrid_summary.csv` | Final hybrid: detection and false alarms | Chapter 4 |
| `05_shap_global.png` | Features the AI relies on most | Chapter 4: explainable AI |
| `05_shap_per_attack.png` | Which features identify each attack type | Chapter 4 |
| `05_shap_example_*.png` | Why the AI flagged one specific flow | Chapter 4 + slides |

Models saved for Week 3: `models/hybrid.joblib` (XGBoost and settings) and `models/autoencoder.pt` (neural network).

### Methodology for Week 2 (short version for the thesis)

- Rule baseline: an alarm if any of 6 flow features is above the P-th percentile of normal training traffic, tested at P = 90, 95, 99, 99.5.
- Autoencoder: 47 → 64 → 32 → 12 → 32 → 64 → 47 neurons, ReLU, MSE loss, Adam, 25 epochs. Trained only on normal traffic (280,000 flows). Inputs are log-transformed and standardized. Threshold = 99th percentile of reconstruction error on separate normal data.
- Hybrid: alarm if XGBoost predicts an attack OR the Autoencoder error is above the threshold.
- Zero-day test (leave-one-attack-out): for each of 6 attack types, XGBoost is retrained without that type, then tested on all of its examples.
- Explainability: exact TreeSHAP values computed by XGBoost on a class-balanced sample of 3,442 test flows.

## Week 3: the working system

### Start the live dashboard (for the defense demo)

```powershell
.\venv\Scripts\streamlit.exe run app.py
```

The browser opens at http://localhost:8501. Then:
1. Press **Start**: normal traffic starts flowing (green).
2. Press an attack button, for example **DDoS**: attack traffic appears and the AI blocks the attackers (red).
3. Show the committee the **Blocked IP addresses** table and the **Latest alerts** table. The "Why" column is the explainable-AI part.
4. Press **Reset** to start again. To stop the dashboard, close the PowerShell window or press Ctrl+C in it.

### Terminal test with a report (for Chapter 4)

```powershell
.\venv\Scripts\python.exe 06_demo_cli.py
```

This launches every attack type once and saves `results/06_system_test.csv`. Last run:
every attacker was blocked within 0–3 seconds, no normal user was blocked, and the AI
analyzed about 1,400 flows per second, including explanations.

### How the system is built (Chapter 3)

```
traffic (replay of unseen test flows)
   -> firewall check: is this IP already blocked?  -> yes: DROPPED
   -> AI detector: XGBoost (attack type + confidence) + Autoencoder (anomaly score)
   -> responder: ALLOW / ALERT / BLOCK  -> Windows Firewall (netsh) or Linux iptables
   -> log (logs/events.csv) + dashboard
```

| File | Role |
|---|---|
| `ids_system/simulator.py` | Replays real test flows as live traffic and gives each flow a source IP |
| `ids_system/detector.py` | Hybrid AI: XGBoost + Autoencoder + SHAP explanation for every alert |
| `ids_system/responder.py` | Decision policy and firewall (block, unblock, whitelist, temporary blocks) |
| `ids_system/engine.py` | Connects everything and writes the log |
| `app.py` | Live dashboard (Streamlit) |
| `06_demo_cli.py` | Automatic test of the whole system |

Decision policy (`ids_system/responder.py`):
- **BLOCK:** an attack with confidence of 90% or more, seen twice from the same IP within 60 seconds (one odd flow must not get a normal user blocked).
- **ALERT:** an attack with confidence of 60–90%, or "normal" with an Autoencoder anomaly score above 1 (possible unknown attack).
- **BLOCK:** 3 alerts from the same IP within 60 seconds.
- Blocks are temporary (10 minutes; 2 minutes in the dashboard). Whitelisted IPs are never blocked.

**Firewall modes:**
- **simulate** (default): safe, nothing on the computer changes.
- **enforce**: creates real Windows Firewall rules named `AI-IDS block <ip>`. It needs administrator rights and should be used only in a test lab. The rules are removed when a block expires or on Reset.

**Attacker IP addresses:** the dataset files have no IP addresses, so the simulator assigns them. Attackers get addresses from 198.51.100.x and 203.0.113.x. These ranges are reserved for documentation and never belong to real computers, so even enforce mode can't block a real address.

## If you move this folder

`venv` stops working after moving. Make it again:

```powershell
python -m venv venv
```
```powershell
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```
