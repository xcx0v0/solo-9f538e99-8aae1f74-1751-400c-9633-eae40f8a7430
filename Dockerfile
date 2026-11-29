FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RECOVERY_DATA=/data

WORKDIR /app

# Install dependencies first to leverage layer caching.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY samples ./samples
COPY tests ./tests

RUN mkdir -p /data
VOLUME ["/data"]

EXPOSE 8080

# A single worker is required by design: the SQLite connection and the exact
# read counters live in process memory. Threads handle concurrent requests,
# all mutations take one lock.
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "1", \
     "--threads", "8", "--timeout", "120", "app.web:create_app()"]
