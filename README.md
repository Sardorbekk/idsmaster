# AI-Qalqon — AI-based network attack detection and response

**Live demo: https://ai-himoya.streamlit.app**

this is my master dessertation work

Master's thesis project: a program that uses artificial intelligence to detect network attacks and respond to them.

## Folders
- `ai_qalqon/` — main, most complete version (detector, responder, Streamlit dashboard `dashboard/`, models, results). See `ai_qalqon/README.md`.
- `ai-ids/` — earlier version with step-by-step scripts `01_prepare_data.py` … `06_demo_cli.py`. See `ai-ids/README.md`.
- `thesis_guide_video.html` — visual guide to the thesis.
- `DGU/` — official software registration: certificate **No. DGU 71774** (`AI-Qalqon_DGU_71774_guvohnoma.pdf`, Ministry of Justice of Uzbekistan, registered 13.12.2026) and the deposit materials submitted with the application.
- `presentation/` — pitch deck and the transcript of the explainer video.

## Protecting a website on shared hosting (Cloudflare mode)
`ai_qalqon/CLOUDFLARE.md` - AI-Qalqon detects attacks in the website's traffic (read through the Cloudflare
Analytics API) and enforces its decisions through the Cloudflare API (challenge or block an IP).
Includes safety features: test mode by default, whitelist, emergency stop, expiring rules, `unblock-all`.

For a site on your own computer/server (no Cloudflare), `ai_qalqon/PROXY.md` runs AI-Qalqon as a reverse-proxy
guard in front of the site: every request passes through it, attacks are detected and blocked at the proxy
(no admin rights, no Npcap). Same detector and response policy, local enforcement.

## Data
- NSL-KDD (`ai_qalqon/data/KDDTrain+.txt`, `KDDTest+.txt`) is included.
- CICIDS2017 CSV files (`ai-ids/data/raw/`) are **not** included because they are too large for GitHub.
  Download them from the Canadian Institute for Cybersecurity (CIC-IDS2017, "MachineLearningCSV") and put them in `ai-ids/data/raw/`,
  then run `ai-ids/01_prepare_data.py` to rebuild `clean.parquet`.

## Run the dashboard
Online: https://ai-himoya.streamlit.app

Locally, from the repository root:
```
pip install -r ai_qalqon/dashboard/requirements.txt
streamlit run ai_qalqon/dashboard/app.py
```
