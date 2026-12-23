# Lightweight headless gateway (<120 MB): zero PyTorch/CUDA locally
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Shanghai \
    LLM_STATE=/data/state \
    LLM_BIND=0.0.0.0 \
    LLM_PORT=18080 \
    LLM_TRUST_PROXY=1 \
    PYTHON_KEYRING_BACKEND=core.headless_keyring.FileKeyring \
    STOP_VM_ON_EXIT=1 \
    PUID=1000 \
    PGID=1000

RUN apt-get update && apt-get install -y --no-install-recommends \
      openssh-client ca-certificates tini gosu \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir "google-colab-cli>=0.7.5,<0.9.0"

WORKDIR /app
COPY llm.py ./
COPY core ./core
COPY vm ./vm
COPY ui ./ui
COPY docker/entrypoint.sh /app/docker/entrypoint.sh

RUN chmod +x /app/docker/entrypoint.sh \
    && groupadd -g 1000 appuser \
    && useradd -u 1000 -g appuser -m -d /home/appuser -s /bin/sh appuser \
    && mkdir -p /data/state /home/appuser/.config/colab-cli \
    && chown -R appuser:appuser /data /home/appuser /app

VOLUME ["/data/state"]
EXPOSE 18080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:' + __import__('os').environ.get('LLM_PORT', '18080') + '/healthz', timeout=3)"

ENTRYPOINT ["/usr/bin/tini", "--", "/app/docker/entrypoint.sh"]
