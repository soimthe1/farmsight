# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

# libkrb5 + gssapi are needed by pypsrp for Kerberos/NTLM against Windows hosts.
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential libkrb5-dev krb5-user libssl-dev curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY app ./app
COPY alembic ./alembic
COPY alembic.ini .
COPY --chmod=0755 entrypoint.sh .

EXPOSE 8000
ENTRYPOINT ["./entrypoint.sh"]
CMD ["api"]
