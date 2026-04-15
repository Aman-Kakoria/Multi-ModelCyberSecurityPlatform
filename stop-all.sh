#!/usr/bin/env bash
# =============================================================
# CyberSecurity Platform – Stop All Services
# =============================================================

ROOT="$(cd "$(dirname "$0")" && pwd)"
LOG_DIR="$ROOT/.logs"
PID_FILE="$LOG_DIR/pids.txt"

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'

echo ""
echo -e "${RED}Stopping all CyberSecurity Platform services...${NC}"

if [ -f "$PID_FILE" ]; then
  while read -r pid; do
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null && echo "  Stopped PID $pid"
    fi
  done < "$PID_FILE"
  rm -f "$PID_FILE"
fi

# Also free up the known ports just in case
for PORT in 3000 5173 5174 5175 8000 8001 8080; do
  lsof -ti tcp:"$PORT" | xargs kill -9 2>/dev/null && echo "  Freed port $PORT"
done

echo -e "${GREEN}All services stopped.${NC}"
echo ""
