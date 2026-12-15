FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/srv

WORKDIR /srv
COPY requirements.lock /srv/requirements.lock
RUN pip install --default-timeout=120 -r /srv/requirements.lock

COPY alembic.ini /srv/alembic.ini
COPY app /srv/app

RUN useradd --system --uid 10001 rp && mkdir -p /srv/artifacts && chown rp /srv/artifacts
USER rp

EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips='*' --no-server-header"]
