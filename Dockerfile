# AI-Qalqon namoyish paneli
#   docker build -t ai-qalqon .
#   docker run -p 8501:8501 ai-qalqon
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY ai_qalqon/dashboard/requirements.txt /tmp/requirements.txt
RUN pip install -r /tmp/requirements.txt

COPY .streamlit .streamlit
COPY ai_qalqon/aiqalqon ai_qalqon/aiqalqon
COPY ai_qalqon/dashboard ai_qalqon/dashboard
COPY ai_qalqon/data/KDDTest+.txt ai_qalqon/data/KDDTest+.txt
COPY ai_qalqon/models/thresholds.json ai_qalqon/models/demo_scores_full.npz ai_qalqon/models/
COPY ai_qalqon/results/*.json ai_qalqon/results/
COPY ai_qalqon/results/figures ai_qalqon/results/figures

RUN useradd -m app && chown -R app /app
USER app
EXPOSE 8501
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8501/_stcore/health')"
CMD ["sh", "-c", "streamlit run ai_qalqon/dashboard/app.py --server.port=${PORT:-8501} --server.address=0.0.0.0"]
