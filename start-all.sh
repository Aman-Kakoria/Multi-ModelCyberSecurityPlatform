#!/usr/bin/env bash
# =============================================================
# CyberSecurity Platform – Start All Services
# =============================================================
# Ports used:
#   Home frontend              : 3000
#   Phishing Website frontend  : 5173  |  backend: 8080
#   Email Phishing frontend    : 5174  |  backend: 5000
#   NIDS frontend              : 5175  |  backend: 8001
#   Malware frontend           : 5176  |  backend: 8000
# =============================================================

ROOT="$(cd "$(dirname "$0")" && pwd)"
LOG_DIR="$ROOT/.logs"
mkdir -p "$LOG_DIR"

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

start_service() {
  local name="$1"
  local dir="$2"
  local cmd="$3"
  local log="$LOG_DIR/${name}.log"

  echo -e "${CYAN}▶  Starting $name${NC}"
  pushd "$dir" > /dev/null
  eval "$cmd" > "$log" 2>&1 &
  echo $! >> "$LOG_DIR/pids.txt"
  popd > /dev/null
}

# Clear old PIDs
> "$LOG_DIR/pids.txt"

echo ""
echo -e "${GREEN}╔══════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║     CyberSecurity Platform – Starting All   ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════════╝${NC}"
echo ""

# ── Home ──────────────────────────────────────────────────────
start_service "home-frontend" \
  "$ROOT/home" \
  "npm run dev"

# ── Phishing Website Detection ────────────────────────────────
start_service "phishing-web-backend" \
  "$ROOT/Phishing-Website-Detection-main" \
  "python api.py"

start_service "phishing-web-frontend" \
  "$ROOT/Phishing-Website-Detection-main/phishing-frontend" \
  "npm run dev"

# ── Email Phishing Detection (properemailchecker2) ────────────
start_service "email-phishing-backend" \
  "$ROOT/properemailchecker2" \
  "python api.py"

start_service "email-phishing-frontend" \
  "$ROOT/properemailchecker2/frontend" \
  "npm run dev"

# ── NIDS ──────────────────────────────────────────────────────
start_service "nids-backend" \
  "$ROOT/nidsclaude" \
  "uvicorn api:app --reload --port 8001"

start_service "nids-frontend" \
  "$ROOT/nidsclaude/frontend" \
  "npm run dev"

# ── Malware Detection (propermalware) ─────────────────────────
start_service "malware-backend" \
  "$ROOT/propermalware" \
  "uvicorn backend:app --reload --port 8000"

start_service "malware-frontend" \
  "$ROOT/propermalware/frontend" \
  "npm run dev"

# ── Wait & Print ──────────────────────────────────────────────
sleep 3

echo ""
echo -e "${GREEN}All services started!${NC}"
echo ""
echo -e "${YELLOW}Service URLs:${NC}"
echo -e "  🏠  Home Page              →  http://localhost:3000"
echo -e "  🌐  Phishing Website       →  http://localhost:5173  (API: :8080)"
echo -e "  📧  Email Phishing         →  http://localhost:5174  (API: :5000)"
echo -e "  🛡️   NIDS                   →  http://localhost:5175  (API: :8001)"
echo -e "  🦠  Malware Detection       →  http://localhost:5176  (API: :8000)"
echo ""
echo -e "  Logs: $LOG_DIR/"
echo -e "  Stop: ${CYAN}./stop-all.sh${NC}"
echo ""

# Open home page in browser
open "http://localhost:3000" 2>/dev/null || true
