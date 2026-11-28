FROM python:3.12.16-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Docker initializes a new named volume from this directory's ownership.
# SQLite must also create its WAL/SHM files beside the database.
RUN mkdir -p /data/.volume-init \
    && chown 10001:10001 /data /data/.volume-init \
    && chmod 0750 /data /data/.volume-init

COPY --chown=10001:10001 server.py kev_core.py kev_features.py ./
COPY --chown=10001:10001 web/ ./web/
COPY --chown=10001:10001 fixtures/official/ ./fixtures/official/

USER 10001:10001

EXPOSE 4184
STOPSIGNAL SIGINT

CMD ["python", "server.py", "--host", "0.0.0.0", "--port", "4184", "--db", "/data/kev.sqlite3", "--interval", "3600"]
