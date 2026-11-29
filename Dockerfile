# LitSentinel — Reproducible Linux Container (Python 3.12, Zero Heavy Model Downloads)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Minimal OS certs + non-root user created BEFORE copying app files (avoids extra chown OverlayFS layer)
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/bash litsentinel

COPY requirements.txt ./
RUN pip install --upgrade pip "setuptools>=70.1" wheel && pip install -r requirements.txt

COPY --chown=litsentinel:litsentinel . .
RUN pip install --no-deps --no-build-isolation . \
    && rm -rf /app/litsentinel.egg-info /app/build

RUN mkdir -p /app/vault /app/audit /app/quarantine /app/inbox \
    && chown -R litsentinel:litsentinel /app/vault /app/audit /app/quarantine /app/inbox

USER litsentinel

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD sh -c "python -c \"import os, sys, urllib.request; p = os.environ.get('PORT', '8000'); r = urllib.request.urlopen(f'http://127.0.0.1:{p}/api/v1/health', timeout=3); sys.exit(0 if r.status == 200 else 1)\""

CMD ["sh", "-c", "exec python -m litsentinel demo --sandbox --host 0.0.0.0 --port ${PORT:-8000}"]
