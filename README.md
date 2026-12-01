# AI-Qalqon — AI-based network attack detection and response

this is my master dessertation work

Master's thesis project: a program that uses artificial intelligence to detect network attacks and respond to them.

## Folders
- `ai_qalqon/` — main, most complete version (detector, responder, Streamlit dashboard `app.py`, models, results). See `ai_qalqon/README.md`.
- `ai-ids/` — earlier version with step-by-step scripts `01_prepare_data.py` … `06_demo_cli.py`. See `ai-ids/README.md`.
- `thesis_guide_video.html` — visual guide to the thesis.

## Data
- NSL-KDD (`ai_qalqon/data/KDDTrain+.txt`, `KDDTest+.txt`) is included.
- CICIDS2017 CSV files (`ai-ids/data/raw/`) are **not** included because they are too large for GitHub.
  Download them from the Canadian Institute for Cybersecurity (CIC-IDS2017, "MachineLearningCSV") and put them in `ai-ids/data/raw/`,
  then run `ai-ids/01_prepare_data.py` to rebuild `clean.parquet`.

## Run the dashboard
```
cd ai_qalqon
pip install -r requirements.txt
streamlit run app.py
```
