#!/usr/bin/env bash
set -euo pipefail

case "${1:-api}" in
  api)
    exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers
    ;;
  demo)
    # Fictional estate, demo/demo sign-in, no outside services (docker-compose.quickstart.yaml).
    exec python -m app.demo
    ;;
  collector)
    exec python -m app.worker
    ;;
  *)
    exec "$@"
    ;;
esac
