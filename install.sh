#!/usr/bin/env bash
# install.sh: one-liner setup for vulnscan.
#
# Quickstart:
#   curl -fsSL https://raw.githubusercontent.com/morellonet/vulnscan/main/install.sh | bash
#
# Options:
#   --dir <path>      install directory (default: ./vulnscan, or existing checkout)
#   --stacks <dir>    parent directory containing compose stacks (default: parent of --dir)
#   --port <port>     HTTP port for the vulnerability report (default: 8080)
#   --reconfigure     rewrite .env even if it already exists
#   --no-start        prepare files and .env without pulling or starting containers
#   -h, --help        show this help

set -euo pipefail

RAW_BASE="${VULNSCAN_RAW_BASE:-https://raw.githubusercontent.com/morellonet/vulnscan/main}"
DEST=""
STACKS=""
PORT="8080"
RECONF=0
START=1

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dir) DEST="${2%/}"; shift ;;
        --stacks) STACKS="${2%/}"; shift ;;
        --port) PORT="$2"; shift ;;
        --reconfigure) RECONF=1 ;;
        --no-start) START=0 ;;
        -h|--help) awk 'NR>1 && /^#/ {sub(/^# ?/, ""); print; next} NR>1 {exit}' "$0"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

ok()   { echo "  ✓ $*"; }
warn() { echo "  ! $*"; }
die()  { echo "  ✗ $*" >&2; exit 1; }

SCRIPT_DIR="$PWD"
if _resolved="$(readlink -f "$0" 2>/dev/null || echo "$0")" && _dir="$(cd "$(dirname "$_resolved")" 2>/dev/null && pwd)"; then
    SCRIPT_DIR="$_dir"
fi
if [[ -z "$DEST" ]]; then
    if [[ -f "$SCRIPT_DIR/docker-compose.yml" && -f "$SCRIPT_DIR/env.example" ]]; then
        DEST="$SCRIPT_DIR"
    else
        DEST="$PWD/vulnscan"
    fi
fi
if [[ -z "$STACKS" ]]; then
    STACKS="$(dirname "$DEST")"
fi

echo "==> Checking host prerequisites ($(hostname -s), user $(id -un))"
[[ "$(id -u)" -ne 0 ]] || warn "running as root; consider running as your regular docker-group user"
command -v docker >/dev/null || die "docker is not installed"
docker info >/dev/null 2>&1 || die "cannot reach the Docker daemon (check docker service and group membership)"
docker compose version >/dev/null 2>&1 || die "docker compose plugin is missing"
if ! [[ "$PORT" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
    die "invalid --port: $PORT"
fi
ok "docker & compose ready"

fetch_file() {
    local rel="$1" dst="$2"
    if [[ -f "$SCRIPT_DIR/$rel" ]]; then
        if [[ "$(readlink -f "$SCRIPT_DIR/$rel")" != "$(readlink -f "$dst" 2>/dev/null || echo "$dst")" ]]; then
            cp -f "$SCRIPT_DIR/$rel" "$dst"
        fi
    else
        command -v curl >/dev/null || die "curl is required to download $rel"
        curl -fsSL "$RAW_BASE/$rel" -o "$dst" || die "failed to download $RAW_BASE/$rel"
    fi
}

echo "==> Preparing $DEST"
mkdir -p "$DEST/config" "$DEST/data/site" "$DEST/data/nodes" "$DEST/data/snapshots" "$DEST/data/logs"
chmod 755 "$DEST"
chmod 750 "$DEST/config"
chmod 2775 "$DEST/data" "$DEST/data/site" "$DEST/data/nodes" "$DEST/data/snapshots" "$DEST/data/logs"

fetch_file "docker-compose.yml" "$DEST/docker-compose.yml"
fetch_file "docker-compose.blkio.yml" "$DEST/docker-compose.blkio.yml"
fetch_file "env.example" "$DEST/env.example"
fetch_file "config/vulnscan.ini.example" "$DEST/config/vulnscan.ini.example"
fetch_file "config/smtp.ini.example" "$DEST/config/smtp.ini.example"
chmod 644 "$DEST/docker-compose.yml" "$DEST/docker-compose.blkio.yml" "$DEST/env.example"

if [[ ! -f "$DEST/config/vulnscan.ini" ]]; then
    cp "$DEST/config/vulnscan.ini.example" "$DEST/config/vulnscan.ini"
    chmod 640 "$DEST/config/vulnscan.ini"
    ok "created $DEST/config/vulnscan.ini"
else
    ok "keeping existing config/vulnscan.ini"
fi

DOCKER_CFG="$DEST/config/docker-config.json"
if [[ -f "$HOME/.docker/config.json" ]] && [[ -r "$HOME/.docker/config.json" ]]; then
    # Only use ~/.docker/config.json if group/world readable or matching PGID; otherwise keep empty config.
    DOCKER_CFG="$HOME/.docker/config.json"
elif [[ ! -f "$DOCKER_CFG" ]]; then
    echo '{}' > "$DOCKER_CFG"
    chmod 644 "$DOCKER_CFG"
fi

if [[ -f "$DEST/.env" && "$RECONF" -eq 0 ]]; then
    ok "keeping existing .env (--reconfigure to overwrite)"
else
    puid="$(id -u)"
    pgid="$(id -g)"
    dgid="$(stat -c %g /var/run/docker.sock 2>/dev/null || getent group docker | cut -d: -f3 || echo 999)"
    tz="$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null || echo UTC)"
    [[ -n "$tz" ]] || tz="UTC"
    sed -e "s|^DOCKER_GID=.*|DOCKER_GID=$dgid|" \
        -e "s|^PUID=.*|PUID=$puid|" \
        -e "s|^PGID=.*|PGID=$pgid|" \
        -e "s|^TZ=.*|TZ=$tz|" \
        -e "s|^VULNSCAN_PORT=.*|VULNSCAN_PORT=$PORT|" \
        -e "s|^STACKS_DIR=.*|STACKS_DIR=$STACKS|" \
        -e "s|^DOCKER_CONFIG_FILE=.*|DOCKER_CONFIG_FILE=$DOCKER_CFG|" \
        "$DEST/env.example" > "$DEST/.env"
    chmod 600 "$DEST/.env"
    ok "wrote .env (uid=$puid gid=$pgid docker_gid=$dgid tz=$tz port=$PORT stacks=$STACKS)"
fi

if [[ "$START" -eq 1 ]]; then
    echo "==> Pulling images and starting vulnscan"
    cd "$DEST"
    docker compose pull -q
    docker compose run --rm --no-deps vulnscan check-config
    docker compose up -d
    host_name="$(hostname -f 2>/dev/null || hostname -s)"
    echo ""
    echo "==> vulnscan is running!"
    echo "    Web report:  http://${host_name}:${PORT}/"
    echo "    Scan now:    docker exec vulnscan python3 /app/vulnscan.py daily --no-email"
    echo "    Logs:        docker logs -f vulnscan"
fi
