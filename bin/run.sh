#!/usr/bin/env bash
# Run a scan in Docker. Without arguments, it prints examples.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
EIDOLON_UID=$(id -u)  # the reports belong to you, not to the container
export EIDOLON_UID

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

# ── Usage ─────────────────────────────────────────────────────────────────────
if [[ $# -eq 0 ]]; then
  echo "Usage (for all flags: ./bin/run.sh --help):"
  echo "  ./bin/run.sh --email you@example.com --authorized-by you --reason self"
  echo "  ./bin/run.sh --name 'John Smith' --city Reno --state NV --authorized-by you --reason self"
  echo "  ./bin/run.sh --scope scope.toml --authorized-by you --reason 'own hosts'"
  exit 1
fi

AGENT_ARGS=("$@")
MOUNTS=()
for ((i = 0; i < $# - 1; i++)); do
  FLAG=${AGENT_ARGS[i]}
  if [[ "$FLAG" == "--scope" || "$FLAG" == "--targets-file" ]]; then
    FILE=${AGENT_ARGS[i + 1]}
    [[ -f "$FILE" ]] || { echo "Error: no file at $FILE"; exit 1; }
    MOUNTS+=(-v "$(cd "$(dirname "$FILE")" && pwd)/$(basename "$FILE"):/app/${FLAG#--}:ro")
    AGENT_ARGS[i + 1]=/app/${FLAG#--}
    GVM_VOL=greenbone-community-edition_gvmd_socket_vol
    if [[ "$FLAG" == "--scope" ]] && docker volume inspect "$GVM_VOL" &>/dev/null; then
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
  docker run --rm --pull never -v "${GHUNT_VOL}:/creds" --entrypoint test eidolon -f /creds/creds.m 2>/dev/null && echo "yes" || echo "no") 2>/dev/null || GHUNT_CREDS="no"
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
