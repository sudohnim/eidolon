#!/usr/bin/env bash
# bin/run.sh — run an eidolon scan
# Usage: ./bin/run.sh --email target@example.com
#        ./bin/run.sh --name "John Smith" --state CA
#        ./bin/run.sh --scope scope.toml
#        ./bin/run.sh --email addr@example.com --name "John Smith" --state CA --phone +14155550100
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
EIDOLON_UID=$(id -u)  # the reports belong to you, not to the container
export EIDOLON_UID
MODEL=$(sed -nE 's/^OLLAMA_MODEL=([^[:space:]#]+).*/\1/p' "$PROJECT_DIR/.env" 2>/dev/null || true)
MODEL=${MODEL:-llama3.1:8b}

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

# ── Usage ─────────────────────────────────────────────────────────────────────
if [[ $# -eq 0 ]]; then
  echo ""
  echo -e "${BOLD}Usage:${NC}"
  echo "  ./bin/run.sh --email target@example.com"
  echo "  ./bin/run.sh --name \"John Smith\" --state CA"
  echo "  ./bin/run.sh --name \"John Smith\" --city \"San Francisco\" --state CA --zip 94102"
  echo "  ./bin/run.sh --email target@example.com --name \"John Smith\" --state NY --phone +14155550100"
  echo ""
  echo -e "${BOLD}Flags:${NC}"
  echo "  --email   Target email address"
  echo "  --phone   Target phone number"
  echo "  --name    Target full name  (requires at least one of: --city, --state, --zip)"
  echo "  --city    Target city       (narrows broker search results)"
  echo "  --state   Target state, e.g. CA or 'California'  (required with --name)"
  echo "  --zip     Target zip code   (further narrows broker search)"
  echo ""
  echo "At least one of --email, --phone, or --name is required."
  echo "When using --name, you must also provide --city, --state, or --zip."
  echo ""
  exit 1
fi

# Forward all flags to main.py — validation/sanitization happens there
AGENT_ARGS=("$@")
MOUNTS=()
for ((i = 0; i < $# - 1; i++)); do
  if [[ "${AGENT_ARGS[i]}" == "--scope" ]]; then
    SCOPE=${AGENT_ARGS[i + 1]}
    [[ -f "$SCOPE" ]] || { echo "Error: no scope file at $SCOPE"; exit 1; }
    MOUNTS=(-v "$(cd "$(dirname "$SCOPE")" && pwd)/$(basename "$SCOPE"):/app/scope.toml:ro")
    AGENT_ARGS[i + 1]=/app/scope.toml
    GVM_VOL=greenbone-community-edition_gvmd_socket_vol
    if docker volume inspect "$GVM_VOL" &>/dev/null; then
      MOUNTS+=(-v "$GVM_VOL:/run/gvmd")
    fi
  fi
done

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo -e "  ${BOLD}eidolon${NC}"
echo "  Inputs: ${AGENT_ARGS[*]}"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

# ── Pre-flight checks ─────────────────────────────────────────────────────────
echo -e "${BOLD}Running pre-flight checks...${NC}"

# Docker daemon
if ! docker info &>/dev/null 2>&1; then
  echo -e "${RED}✗ Docker daemon not running. Start Docker Desktop first.${NC}"
  exit 1
fi

# .env
if [[ ! -f "$PROJECT_DIR/.env" ]]; then
  echo -e "${RED}✗ .env file missing. Run: cp .env.example .env (every key is optional)${NC}"
  exit 1
fi

# ── Helper: wait for a container to be Docker-healthy ─────────────────────────
wait_healthy() {
  local service="$1"
  local label="$2"
  local max_wait=120  # seconds
  local waited=0

  while [[ $waited -lt $max_wait ]]; do
    local status
    # Find the container for this compose service (project dir based name)
    status=$(docker compose -f "$PROJECT_DIR/docker-compose.yml" ps --format json "$service" 2>/dev/null \
      | python3 -c "import sys,json; data=json.load(sys.stdin); print(data[0].get('Health','') if data else '')" 2>/dev/null || echo "")

    if [[ "$status" == "healthy" ]]; then
      return 0
    fi
    sleep 3
    waited=$((waited + 3))
    if (( waited % 15 == 0 )); then
      echo "  Still waiting for $label... (${waited}s)"
    fi
  done

  echo "  Check logs: docker compose logs $service"
  return 1
}

# ── Ollama ────────────────────────────────────────────────────────────────────
OL_UP=$(docker compose -f "$PROJECT_DIR/docker-compose.yml" ps --format json ollama 2>/dev/null \
  | python3 -c "import sys,json; data=json.load(sys.stdin); print(data[0].get('Health','') if data else '')" 2>/dev/null || echo "")

if [[ "$OL_UP" != "healthy" ]]; then
  echo -e "${YELLOW}! Ollama not healthy. Starting...${NC}"
  docker compose -f "$PROJECT_DIR/docker-compose.yml" up -d ollama && wait_healthy ollama Ollama && OL_UP=healthy
fi

# ── Check the model ──────────────────────────────────────────────────────
if [[ "$OL_UP" == "healthy" ]] && ! docker compose -f "$PROJECT_DIR/docker-compose.yml" exec -T ollama ollama list | grep -q "$MODEL"; then
  echo -e "${YELLOW}! $MODEL not found. Pulling (this may take a while)...${NC}"
  docker compose -f "$PROJECT_DIR/docker-compose.yml" exec -T ollama ollama pull $MODEL || OL_UP="no model"
fi
if [[ "$OL_UP" == "healthy" ]]; then
  echo -e "${GREEN}✓ Ollama and $MODEL ready${NC}"
else
  echo -e "${RED}! SKIPPED: Ollama is not ready. The report has no written narrative.${NC}"
fi

# ── Build agent image if needed ───────────────────────────────────────────────
if ! docker image inspect eidolon &>/dev/null 2>&1; then
  echo -e "${YELLOW}! eidolon image not found. Building...${NC}"
  docker compose -f "$PROJECT_DIR/docker-compose.yml" build eidolon
fi
echo -e "${GREEN}✓ eidolon image ready${NC}"

# ── GHunt nudge ───────────────────────────────────────────────────────────────
COMPOSE_PROJECT=$(docker compose -f "$PROJECT_DIR/docker-compose.yml" config 2>/dev/null | sed -n 's/^name: //p' || true)
GHUNT_VOL="${COMPOSE_PROJECT}_ghunt_login"
GHUNT_CREDS=$(docker volume inspect "$GHUNT_VOL" &>/dev/null 2>&1 && \
  docker run --rm -v "${GHUNT_VOL}:/creds" alpine test -f /creds/creds.m 2>/dev/null && echo "yes" || echo "no") 2>/dev/null || GHUNT_CREDS="no"
LOCAL_GHUNT="$HOME/.malfrats/ghunt/creds.m"

if [[ ! -f "$LOCAL_GHUNT" && "$GHUNT_CREDS" != "yes" ]]; then
  echo -e "${RED}! SKIPPED: GHunt has no Google login. To turn it on: ./bin/ghunt-login.sh${NC}"
fi

echo ""

# ── Run scan ──────────────────────────────────────────────────────────────────
echo -e "${BOLD}Starting scan...${NC}"
echo ""

mkdir -p "$PROJECT_DIR/output"

docker compose -f "$PROJECT_DIR/docker-compose.yml" run --rm --no-deps ${MOUNTS[@]+"${MOUNTS[@]}"} eidolon "${AGENT_ARGS[@]}"

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo -e "  ${GREEN}Scan complete.${NC} Reports saved to ./output/"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
