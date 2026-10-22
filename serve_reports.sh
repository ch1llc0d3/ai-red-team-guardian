#!/usr/bin/env bash
# Serve AI Red Team Guardian reports on localhost:8080
# Usage: serve_reports.sh [port] [directory]
PORT="${1:-8080}"
DIR="${2:-/tmp/airtg_demo4}"
exec python3 -m http.server "$PORT" --directory "$DIR"
