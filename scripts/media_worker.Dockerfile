FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    MEDIA_WORKER_HOST=0.0.0.0 \
    OMP_THREAD_LIMIT=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    ffmpeg tesseract-ocr tesseract-ocr-por tesseract-ocr-eng libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt scripts/media_worker_requirements.txt /tmp/
RUN pip install --no-cache-dir -r /tmp/requirements.txt -r /tmp/media_worker_requirements.txt \
    && useradd --create-home worker

COPY config.py database.py ./
COPY ai/ ./ai/
COPY automod/ ./automod/
COPY utils/ ./utils/
COPY security/ ./security/
COPY protection/ ./protection/
COPY media_moderation/ ./media_moderation/
COPY scripts/media_worker.py ./scripts/media_worker.py

USER worker
EXPOSE 10000
CMD ["python", "-m", "scripts.media_worker"]
