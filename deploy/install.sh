#!/usr/bin/env bash
set -euo pipefail

# Interactive installer for vps-ha-monitor (agent or hub role).
# Usage:
#   sudo bash deploy/install.sh --role agent [--dry-run]
#   sudo bash deploy/install.sh --role hub [--domain status.example.com] [--with-nginx] [--with-certbot] [--dry-run]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

ROLE=""
CONFIG_DIR="/etc/vps-ha"
INSTALL_DIR="/usr/local/sbin"
SYSTEMD_DIR="/etc/systemd/system"
NGINX_AVAIL_DIR="/etc/nginx/sites-available"
NGINX_ENABLED_DIR="/etc/nginx/sites-enabled"
CERTBOT_WEBROOT="/var/www/certbot"
DRY_RUN=0
NON_INTERACTIVE=0
ENABLE_SERVICE=0
WITH_NGINX=0
WITH_CERTBOT=0
FORCE=0
ALLOW_PUBLIC_BIND=0

BIND_ADDR=""
PORT=""
PRIMARY_PRIVATE_IP=""
DOMAIN=""
DASH_USER_VAL="admin"
SINGLE_NODE=0

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Options:
  --role agent|hub          Component to install (prompted if omitted)
  --config-dir PATH         Config directory (default: /etc/vps-ha)
  --install-dir PATH        Binary install directory (default: /usr/local/sbin)
  --bind IP                 Bind IP (agent default: 10.99.0.1, hub default: 127.0.0.1)
  --port PORT               Listen port (agent default: 9101, hub default: 9100)
  --primary-ip IP           Primary agent private IP for hub config (default: 10.99.0.1)
  --user NAME               Dashboard Basic Auth username (default: admin)
  --domain FQDN             Dashboard domain for Nginx/Certbot template (hub only)
  --single-node             Configure hub in single_node mode (hub only)
  --allow-public-bind       Explicitly allow agent wildcard/public bind
  --enable-service          Run systemctl daemon-reload and enable --now
  --with-nginx              Render Nginx template to sites-available/enabled (hub only)
  --with-certbot            Run certbot certonly --webroot for --domain (hub only)
  --force                   Overwrite existing env/config files (creates .bak first)
  --non-interactive         Do not prompt; auto-generate random token/password
  --dry-run                 Print planned actions without writing files or running services
  -h, --help                Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --role) ROLE="${2:-}"; shift 2 ;;
    --config-dir) CONFIG_DIR="${2:-}"; shift 2 ;;
    --install-dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    --bind) BIND_ADDR="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --primary-ip) PRIMARY_PRIVATE_IP="${2:-}"; shift 2 ;;
    --user) DASH_USER_VAL="${2:-}"; shift 2 ;;
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --single-node) SINGLE_NODE=1; shift ;;
    --allow-public-bind) ALLOW_PUBLIC_BIND=1; shift ;;
    --enable-service) ENABLE_SERVICE=1; shift ;;
    --with-nginx) WITH_NGINX=1; shift ;;
    --with-certbot) WITH_CERTBOT=1; shift ;;
    --force) FORCE=1; shift ;;
    --non-interactive) NON_INTERACTIVE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

log() { echo "[install] $*"; }
run_or_dry() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required." >&2
  exit 1
fi

if [[ -z "$ROLE" ]]; then
  if [[ "$NON_INTERACTIVE" -eq 1 ]]; then
    echo "ERROR: --role (agent|hub) is required in --non-interactive mode." >&2
    exit 1
  fi
  read -r -p "Select role [agent/hub]: " ROLE
fi

if [[ "$ROLE" != "agent" && "$ROLE" != "hub" ]]; then
  echo "ERROR: --role must be 'agent' or 'hub', got '$ROLE'." >&2
  exit 1
fi

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Run as root (sudo) or pass --dry-run." >&2
  exit 1
fi

# Defaults per role
if [[ "$ROLE" == "agent" ]]; then
  [[ -n "$BIND_ADDR" ]] || BIND_ADDR="10.99.0.1"
  [[ -n "$PORT" ]] || PORT="9101"
else
  [[ -n "$BIND_ADDR" ]] || BIND_ADDR="127.0.0.1"
  [[ -n "$PORT" ]] || PORT="9100"
  [[ -n "$PRIMARY_PRIVATE_IP" ]] || PRIMARY_PRIVATE_IP="10.99.0.1"
fi

if [[ "$NON_INTERACTIVE" -eq 0 ]]; then
  read -r -p "Bind IP [${BIND_ADDR}]: " input_bind
  [[ -n "$input_bind" ]] && BIND_ADDR="$input_bind"
  read -r -p "Port [${PORT}]: " input_port
  [[ -n "$input_port" ]] && PORT="$input_port"
  if [[ "$ROLE" == "hub" && "$SINGLE_NODE" -eq 0 ]]; then
    read -r -p "Primary agent private IP [${PRIMARY_PRIVATE_IP}]: " input_pip
    [[ -n "$input_pip" ]] && PRIMARY_PRIVATE_IP="$input_pip"
    read -r -p "Dashboard username [${DASH_USER_VAL}]: " input_user
    [[ -n "$input_user" ]] && DASH_USER_VAL="$input_user"
    if [[ "$WITH_NGINX" -eq 1 && -z "$DOMAIN" ]]; then
      read -r -p "Dashboard domain (e.g. status.example.com): " DOMAIN
    fi
  fi
fi

# Validate agent bind address using agent's built-in validator
if [[ "$ROLE" == "agent" ]]; then
  ALLOW_FLAG="false"
  [[ "$ALLOW_PUBLIC_BIND" -eq 1 ]] && ALLOW_FLAG="true"
  python3 - "$REPO_ROOT/agent/vps-ha-agent.py" "$BIND_ADDR" "$ALLOW_FLAG" <<'PYEOF'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("agent", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.validate_bind_address(sys.argv[2], allow_public_bind=(sys.argv[3] == "true"))
PYEOF
fi

if [[ "$WITH_NGINX" -eq 1 || "$WITH_CERTBOT" -eq 1 ]]; then
  if [[ "$ROLE" != "hub" ]]; then
    echo "ERROR: --with-nginx / --with-certbot only apply to --role hub." >&2
    exit 1
  fi
  if [[ -z "$DOMAIN" ]]; then
    echo "ERROR: --domain is required with --with-nginx or --with-certbot." >&2
    exit 1
  fi
fi

if [[ ! "$PORT" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
  echo "ERROR: Invalid port '$PORT'." >&2
  exit 1
fi

ENV_FILE="${CONFIG_DIR}/monitor.env"
CFG_FILE="${CONFIG_DIR}/dashboard.json"

log "Role: ${ROLE} | Bind: ${BIND_ADDR}:${PORT} | Config dir: ${CONFIG_DIR} | Dry-run: ${DRY_RUN}"

run_or_dry mkdir -p "$CONFIG_DIR" "$INSTALL_DIR"
run_or_dry chmod 750 "$CONFIG_DIR"

# Install scripts & systemd unit
if [[ "$ROLE" == "agent" ]]; then
  SRC_PY="${REPO_ROOT}/agent/vps-ha-agent.py"
  DST_PY="${INSTALL_DIR}/vps-ha-agent.py"
  SRC_UNIT="${REPO_ROOT}/deploy/vps-ha-agent.service"
  DST_UNIT="${SYSTEMD_DIR}/vps-ha-agent.service"
  UNIT_NAME="vps-ha-agent.service"
else
  SRC_PY="${REPO_ROOT}/dashboard/vps-ha-dashboard.py"
  DST_PY="${INSTALL_DIR}/vps-ha-dashboard.py"
  SRC_UNIT="${REPO_ROOT}/deploy/vps-ha-dashboard.service"
  DST_UNIT="${SYSTEMD_DIR}/vps-ha-dashboard.service"
  UNIT_NAME="vps-ha-dashboard.service"
fi

run_or_dry install -m 755 "$SRC_PY" "$DST_PY"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] render unit ${SRC_UNIT} -> ${DST_UNIT} (using ${INSTALL_DIR} and ${CONFIG_DIR})"
else
  python3 - "$SRC_UNIT" "$DST_UNIT" "$INSTALL_DIR" "$CONFIG_DIR" <<'PYEOF'
import sys
src, dst, idir, cdir = sys.argv[1:5]
with open(src, "r", encoding="utf-8") as f:
    text = f.read()
text = text.replace("/usr/local/sbin", idir).replace("/etc/vps-ha", cdir)
with open(dst, "w", encoding="utf-8") as f:
    f.write(text)
PYEOF
  chmod 644 "$DST_UNIT"
fi

# Generate or preserve dashboard.json
if [[ -f "$CFG_FILE" && "$FORCE" -eq 0 ]]; then
  log "Keeping existing ${CFG_FILE} (use --force to overwrite)."
else
  if [[ -f "$CFG_FILE" && "$FORCE" -eq 1 ]]; then
    run_or_dry cp -a "$CFG_FILE" "${CFG_FILE}.bak"
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    MODE_LABEL="active_passive"
    [[ "$SINGLE_NODE" -eq 1 ]] && MODE_LABEL="single_node"
    echo "[dry-run] write ${CFG_FILE} from config/dashboard.example.json (mode=${MODE_LABEL})"
  else
    python3 - "${REPO_ROOT}/config/dashboard.example.json" "$CFG_FILE" "$ROLE" "$PRIMARY_PRIVATE_IP" "$SINGLE_NODE" <<'PYEOF'
import json, sys
src, dst, role, primary_ip, single_node = sys.argv[1:6]
with open(src, "r", encoding="utf-8") as f:
    cfg = json.load(f)
if role == "hub":
    if single_node == "1":
        cfg["mode"] = "single_node"
        cfg["features"]["enable_ha_monitor"] = False
        cfg["features"]["enable_lsyncd"] = False
    else:
        cfg["nodes"]["primary"]["private_ip"] = primary_ip
        cfg["nodes"]["primary"]["agent_url"] = f"http://{primary_ip}:9101/metrics"
with open(dst, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PYEOF
    chmod 640 "$CFG_FILE"
  fi
fi

# Generate or preserve monitor.env (chmod 600)
GEN_TOKEN=""
GEN_PASS=""
if [[ -f "$ENV_FILE" && "$FORCE" -eq 0 ]]; then
  log "Keeping existing ${ENV_FILE} (use --force to overwrite)."
else
  if [[ -f "$ENV_FILE" && "$FORCE" -eq 1 ]]; then
    run_or_dry cp -a "$ENV_FILE" "${ENV_FILE}.bak"
  fi

  if [[ "$NON_INTERACTIVE" -eq 1 || "$DRY_RUN" -eq 1 ]]; then
    GEN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
    if [[ "$ROLE" == "hub" ]]; then
      GEN_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(16))')"
    fi
  else
    read -r -p "Shared MONITOR_TOKEN (leave blank to auto-generate): " GEN_TOKEN
    if [[ -z "$GEN_TOKEN" ]]; then
      GEN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
    fi
    if [[ "$ROLE" == "hub" ]]; then
      read -r -s -p "Dashboard password (leave blank to auto-generate): " GEN_PASS
      echo ""
      if [[ -z "$GEN_PASS" ]]; then
        GEN_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(16))')"
      else
        read -r -s -p "Confirm dashboard password: " GEN_PASS_CONFIRM
        echo ""
        if [[ "$GEN_PASS" != "$GEN_PASS_CONFIRM" ]]; then
          echo "ERROR: Passwords do not match." >&2
          exit 1
        fi
      fi
    fi
  fi

  if [[ "$DRY_RUN" -eq 1 ]]; then
    AUTH_LABEL="agent role"
    [[ "$ROLE" == "hub" ]] && AUTH_LABEL="PBKDF2 hash generated"
    echo "[dry-run] write ${ENV_FILE} with chmod 600 (token generated, ${AUTH_LABEL})"
  else
    PASS_HASH=""
    if [[ "$ROLE" == "hub" ]]; then
      PASS_HASH="$(printf '%s\n' "$GEN_PASS" | python3 "$DST_PY" --hash-password --password-stdin)"
    fi
    ALLOW_STR="false"
    [[ "$ALLOW_PUBLIC_BIND" -eq 1 ]] && ALLOW_STR="true"
    (
      umask 077
      {
        echo "# Generated by deploy/install.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "MONITOR_TOKEN=${GEN_TOKEN}"
        if [[ "$ROLE" == "agent" ]]; then
          echo "AGENT_BIND=${BIND_ADDR}"
          echo "AGENT_PORT=${PORT}"
          echo "AGENT_CONFIG=${CFG_FILE}"
          echo "AGENT_ALLOW_PUBLIC_BIND=${ALLOW_STR}"
        else
          echo "DASH_USER=${DASH_USER_VAL}"
          echo "DASH_PASS_HASH=${PASS_HASH}"
          echo "DASH_BIND_ADDRS=${BIND_ADDR}"
          echo "DASH_PORT=${PORT}"
          echo "DASH_CONFIG=${CFG_FILE}"
        fi
      } > "$ENV_FILE"
    )
    chmod 600 "$ENV_FILE"
    log "Wrote ${ENV_FILE} (chmod 600)."
    if [[ "$ROLE" == "agent" ]]; then
      log "IMPORTANT: Copy MONITOR_TOKEN into the hub's monitor.env (not echoed to avoid log leaks; read with: sudo grep MONITOR_TOKEN ${ENV_FILE})."
    else
      log "Generated credentials saved in ${ENV_FILE}. Inspect token/username with sudo; store the password in your password manager."
      if [[ "$NON_INTERACTIVE" -eq 1 ]]; then
        CRED_FILE="/root/.vps-ha-monitor-initial.txt"
        (
          umask 077
          printf 'DASH_USER=%s\nDASH_PASS=%s\n' "$DASH_USER_VAL" "$GEN_PASS" > "$CRED_FILE"
        )
        chmod 600 "$CRED_FILE"
        log "Non-interactive initial password written to ${CRED_FILE} (chmod 600). Delete it after saving!"
      fi
    fi
  fi
fi

# Validate installed config
if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] validate config via ${DST_PY} --check-config"
else
  if [[ "$ROLE" == "agent" ]]; then
    if [[ "$ALLOW_PUBLIC_BIND" -eq 1 ]]; then
      python3 "$DST_PY" --env "$ENV_FILE" --config "$CFG_FILE" --allow-public-bind --check-config
    else
      python3 "$DST_PY" --env "$ENV_FILE" --config "$CFG_FILE" --check-config
    fi
  else
    python3 "$DST_PY" --env "$ENV_FILE" --config "$CFG_FILE" --check-config
  fi
fi

# Optional Nginx template render
if [[ "$WITH_NGINX" -eq 1 ]]; then
  NGINX_CONF="${NGINX_AVAIL_DIR}/${DOMAIN}.conf"
  NGINX_LINK="${NGINX_ENABLED_DIR}/${DOMAIN}.conf"
  run_or_dry mkdir -p "$CERTBOT_WEBROOT" "$NGINX_AVAIL_DIR" "$NGINX_ENABLED_DIR"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] render nginx template -> ${NGINX_CONF} and symlink ${NGINX_LINK}"
    echo "[dry-run] nginx -t && systemctl reload nginx"
  else
    UPSTREAM_HOST="$(echo "$BIND_ADDR" | cut -d',' -f1)"
    python3 - "${REPO_ROOT}/deploy/nginx-status.conf.template" "$NGINX_CONF" "$DOMAIN" "$UPSTREAM_HOST" "$PORT" "$CERTBOT_WEBROOT" <<'PYEOF'
import sys
src, dst, domain, uhost, uport, webroot = sys.argv[1:7]
with open(src, "r", encoding="utf-8") as f:
    text = f.read()
text = (
    text.replace("__DOMAIN__", domain)
    .replace("__UPSTREAM_HOST__", uhost)
    .replace("__UPSTREAM_PORT__", uport)
    .replace("__CERTBOT_WEBROOT__", webroot)
)
with open(dst, "w", encoding="utf-8") as f:
    f.write(text)
PYEOF
    ln -sfn "$NGINX_CONF" "$NGINX_LINK"
    log "Rendered ${NGINX_CONF}."
    log "Note: Obtain TLS cert before reloading Nginx if /etc/letsencrypt/live/${DOMAIN}/ does not exist yet."
  fi
fi

if [[ "$WITH_CERTBOT" -eq 1 ]]; then
  run_or_dry certbot certonly --webroot -w "$CERTBOT_WEBROOT" -d "$DOMAIN"
fi

if [[ "$ENABLE_SERVICE" -eq 1 ]]; then
  run_or_dry systemctl daemon-reload
  run_or_dry systemctl enable --now "$UNIT_NAME"
  run_or_dry systemctl --no-pager --full status "$UNIT_NAME" || true
else
  log "To enable service: sudo systemctl daemon-reload && sudo systemctl enable --now ${UNIT_NAME}"
fi

log "Done."
