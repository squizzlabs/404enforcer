FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LOCK_FILE=/tmp/404enforcer.lock
WORKDIR /app
COPY enforcer.py scheduler.py ./
USER 65532:65532
ENTRYPOINT ["python", "scheduler.py"]
