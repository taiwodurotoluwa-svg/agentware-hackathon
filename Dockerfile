# LitSentinel — Reproducible Linux Container (Python 3.12, Zero Heavy Model Downloads)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Minimal OS libs for PyMuPDF + healthcheck
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY . .

# Create runtime directories and switch to non-root user
RUN useradd --create-home --shell /bin/bash litsentinel \
    && mkdir -p /app/vault /app/audit /app/quarantine /app/inbox \
    && chown -R litsentinel:litsentinel /app

USER litsentinel

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3)"

CMD ["python", "-m", "litsentinel", "demo", "--sandbox", "--host", "0.0.0.0", "--port", "8000"]
