#!/usr/bin/env python3
"""Universal read-only metrics agent for vps-ha-monitor (Python 3 stdlib only).

Binds strictly to a private/VPN/loopback IP address by default unless explicitly
overridden with --allow-public-bind or AGENT_ALLOW_PUBLIC_BIND=true.
"""
import argparse
import collections
import datetime
import hmac
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None

DEFAULT_ENV_PATH = "/etc/vps-ha/monitor.env"
DEFAULT_CONFIG_PATH = "/etc/vps-ha/dashboard.json"

ALLOWED_PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT / Tailscale / WireGuard overlay
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),       # IPv6 ULA
    ipaddress.ip_network("fe80::/10"),      # IPv6 link-local
)

DEFAULT_AGENT_CONFIG = {
    "timezone": "UTC",
    "timezone_label": "UTC",
    "healthz_enabled": True,
    "healthz_public": False,
    "refresh": {
        "metrics_interval_sec": 10,
    },
    "nodes": {
        "primary": {
            "role": "primary",
            "services": ["docker", "mariadb", "lsyncd", "wg-quick@wg0", "fail2ban", "cron"],
            "wireguard_interface": "wg0",
            "fence_file": "/etc/vps-ha/FENCED_BY_STANDBY",
            "lsyncd_log": "/var/log/lsyncd.log",
            "backup_fallback_marker": "vps-backup-fallback",
        }
    },
    "features": {
        "enable_ha_monitor": True,
        "enable_mariadb": True,
        "enable_postgres": True,
        "enable_lsyncd": True,
        "enable_docker": True,
        "enable_restic": True,
        "enable_wireguard": True,
    },
    "database": {
        "mariadb_command": "mariadb",
        "postgres_mode": "docker",
        "postgres_container": "central-postgres",
        "postgres_user": "postgres",
        "postgres_command": "psql",
    },
    "paths": {
        "backup_log_file": "/var/log/vps-ha-backup.log",
        "disk_mount": "/",
    },
}


def deep_merge(base, override):
    result = json.loads(json.dumps(base))
    if not isinstance(override, dict):
        return result
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(result.get(k), dict):
            result[k] = deep_merge(result[k], v)
        else:
            result[k] = v
    return result


def load_env(path):
    cfg = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                v = v[1:-1]
            cfg[k.strip()] = v
    return cfg


def load_config(path):
    if not path or not os.path.exists(path):
        return json.loads(json.dumps(DEFAULT_AGENT_CONFIG))
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    if not isinstance(raw, dict):
        raise ValueError("Configuration root must be a JSON object")
    return deep_merge(DEFAULT_AGENT_CONFIG, raw)


def parse_bool(val, default=False):
    if isinstance(val, bool):
        return val
    if val is None:
        return default
    return str(val).strip().lower() in ("1", "true", "yes", "on")


def validate_bind_address(host, allow_public_bind=False):
    """Reject wildcard binds and public IPs unless allow_public_bind is True."""
    raw = (host or "").strip()
    if not raw:
        raise ValueError("AGENT_BIND cannot be empty")
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise ValueError(f"AGENT_BIND must be a valid IP address, got: {raw!r}") from exc

    if addr.is_unspecified:
        if not allow_public_bind:
            raise ValueError(
                f"Refusing to bind agent to wildcard address {addr}. "
                "Use a private/WireGuard IP or pass --allow-public-bind explicitly."
            )
        return str(addr)

    is_allowed_private = any(
        addr.version == net.version and addr in net
        for net in ALLOWED_PRIVATE_NETS
    )
    if not is_allowed_private and not allow_public_bind:
        raise ValueError(
            f"Refusing to bind agent to non-private IP {addr}. "
            "Bind to a WireGuard/RFC1918/loopback address or pass --allow-public-bind explicitly."
        )
    return str(addr)


def validate_token(token):
    t = (token or "").strip()
    if len(t) < 24:
        raise ValueError("MONITOR_TOKEN must be at least 24 characters long")
    if "REPLACE_WITH" in t.upper():
        raise ValueError("MONITOR_TOKEN still contains a placeholder value")
    return t


def format_now(cfg):
    tz_name = cfg.get("timezone", "UTC")
    tz_label = cfg.get("timezone_label") or tz_name
    tz_obj = datetime.timezone.utc
    if ZoneInfo is not None:
        try:
            tz_obj = ZoneInfo(tz_name)
        except Exception:
            tz_obj = datetime.timezone.utc
            if tz_name != "UTC":
                tz_label = "UTC"
    now = datetime.datetime.now(tz_obj)
    return f"{now.strftime('%Y-%m-%d %H:%M:%S')} {tz_label}"


def run_cmd(args, timeout=5):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout.strip()
    except Exception as exc:
        return -1, str(exc)


def parse_mem_to_mib(val):
    m = re.match(r"^\s*([0-9.]+)\s*([KMGTP]?i?B)\s*$", val or "", re.I)
    if not m:
        return None
    num = float(m.group(1))
    unit = m.group(2).lower()
    factors = {
        "b": 1 / (1024 * 1024),
        "kb": 1000 / (1024 * 1024),
        "kib": 1 / 1024,
        "mb": 1000 * 1000 / (1024 * 1024),
        "mib": 1.0,
        "gb": 1000**3 / (1024 * 1024),
        "gib": 1024.0,
        "tb": 1000**4 / (1024 * 1024),
        "tib": 1024.0 * 1024.0,
    }
    return round(num * factors.get(unit, 1.0), 1)


class CpuTracker:
    def __init__(self, stat_path="/proc/stat"):
        self.stat_path = stat_path
        self.prev = self._read()

    def _read(self):
        with open(self.stat_path, "r", encoding="utf-8") as f:
            parts = list(map(int, f.readline().split()[1:9]))
        idle = parts[3] + parts[4]
        total = sum(parts)
        return total, idle

    def pct(self):
        cur = self._read()
        dt = cur[0] - self.prev[0]
        di = cur[1] - self.prev[1]
        self.prev = cur
        if dt <= 0:
            return 0.0
        return round(max(0.0, min(100.0, (dt - di) * 100.0 / dt)), 1)


def read_mem_swap(meminfo_path="/proc/meminfo"):
    info = {}
    with open(meminfo_path, "r", encoding="utf-8") as f:
        for line in f:
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            parts = v.strip().split()
            if parts and parts[0].isdigit():
                info[k.strip()] = int(parts[0])
    mem_total = round(info.get("MemTotal", 0) / 1024, 1)
    mem_avail = round(info.get("MemAvailable", 0) / 1024, 1)
    mem_used = round(max(0.0, mem_total - mem_avail), 1)
    swap_total = round(info.get("SwapTotal", 0) / 1024, 1)
    swap_free = round(info.get("SwapFree", 0) / 1024, 1)
    swap_used = round(max(0.0, swap_total - swap_free), 1)
    return {
        "mem_total_mib": mem_total,
        "mem_used_mib": mem_used,
        "mem_avail_mib": mem_avail,
        "mem_pct": round(mem_used * 100.0 / mem_total, 1) if mem_total else 0.0,
        "swap_total_mib": swap_total,
        "swap_used_mib": swap_used,
        "swap_pct": round(swap_used * 100.0 / swap_total, 1) if swap_total else 0.0,
    }


def read_uptime(uptime_path="/proc/uptime"):
    with open(uptime_path, "r", encoding="utf-8") as f:
        return int(float(f.read().split()[0]))


def read_wg(interface="wg0"):
    rc, out = run_cmd(["wg", "show", interface, "dump"], timeout=3)
    if rc != 0 or not out:
        return {"up": False, "interface": interface, "peers": []}
    lines = out.splitlines()
    peers = []
    now = int(time.time())
    for ln in lines[1:]:
        cols = ln.split("\t")
        if len(cols) >= 8:
            hs = int(cols[4]) if cols[4].isdigit() else 0
            peers.append({
                "endpoint": cols[2],
                "allowed_ips": cols[3],
                "handshake_age_sec": (now - hs) if hs > 0 else None,
                "rx_bytes": int(cols[5]) if cols[5].isdigit() else 0,
                "tx_bytes": int(cols[6]) if cols[6].isdigit() else 0,
            })
    return {"up": True, "interface": interface, "peers": peers}


def read_services(names):
    res = {}
    for n in names:
        rc, out = run_cmd(["systemctl", "is-active", n], timeout=3)
        res[n] = out.splitlines()[0] if out else ("active" if rc == 0 else "unknown")
    return res


def read_docker():
    rc, out = run_cmd(["docker", "ps", "-a", "--format", "{{json .}}"], timeout=5)
    if rc != 0:
        return []
    items = {}
    for line in out.splitlines():
        try:
            d = json.loads(line)
            name = d.get("Names", "")
            items[name] = {
                "name": name,
                "image": d.get("Image", ""),
                "state": d.get("State", ""),
                "status": d.get("Status", ""),
                "cpu_pct": 0.0,
                "mem_mib": 0.0,
            }
        except Exception:
            continue
    rc2, out2 = run_cmd(["docker", "stats", "--no-stream", "--format", "{{json .}}"], timeout=8)
    if rc2 == 0:
        for line in out2.splitlines():
            try:
                s = json.loads(line)
                name = s.get("Name", "")
                if name in items:
                    items[name]["cpu_pct"] = float((s.get("CPUPerc") or "0").replace("%", "").strip() or 0)
                    mu = (s.get("MemUsage") or "").split("/")[0]
                    items[name]["mem_mib"] = parse_mem_to_mib(mu) or 0.0
            except Exception:
                continue
    return sorted(items.values(), key=lambda x: x["name"])


def read_mariadb_primary(mariadb_cmd="mariadb"):
    rc, out = run_cmd([mariadb_cmd, "-e", "SHOW MASTER STATUS\\G"], timeout=4)
    if rc != 0:
        return {"ok": False, "role": "primary", "error": out[:200]}
    kv = {}
    for ln in out.splitlines():
        if ":" in ln and not ln.startswith("*"):
            k, v = ln.split(":", 1)
            kv[k.strip()] = v.strip()
    return {
        "ok": True,
        "role": "primary",
        "file": kv.get("File", ""),
        "position": kv.get("Position", ""),
        "binlog_do_db": kv.get("Binlog_Do_DB", ""),
    }


def read_pg_primary(db_cfg=None):
    db_cfg = db_cfg or {}
    mode = db_cfg.get("postgres_mode", "docker")
    user = db_cfg.get("postgres_user", "postgres")
    psql_cmd = db_cfg.get("postgres_command", "psql")
    container = db_cfg.get("postgres_container", "central-postgres")
    sql = (
        "SELECT client_addr, state, sync_state, COALESCE(replay_lag::text,''), "
        "sent_lsn::text, replay_lsn::text, "
        "COALESCE(pg_wal_lsn_diff(sent_lsn, replay_lsn)::bigint, 0) "
        "FROM pg_stat_replication;"
    )
    if mode == "local":
        cmd = [psql_cmd, "-U", user, "-AtF", "|", "-c", sql]
    else:
        cmd = ["docker", "exec", container, psql_cmd, "-U", user, "-AtF", "|", "-c", sql]
    rc, out = run_cmd(cmd, timeout=5)
    if rc != 0:
        return {"ok": False, "role": "primary", "error": out[:200], "replicas": []}
    replicas = []
    for ln in out.splitlines():
        p = ln.split("|")
        if len(p) >= 7:
            replicas.append({
                "client_addr": p[0],
                "state": p[1],
                "sync_state": p[2],
                "replay_lag": p[3],
                "sent_lsn": p[4],
                "replay_lsn": p[5],
                "lag_bytes": int(p[6]) if p[6].lstrip("-").isdigit() else None,
            })
    return {"ok": True, "role": "primary", "replicas": replicas}


def tail_file(path, n=5):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return list(collections.deque(f, maxlen=n))
    except Exception:
        return []


def collect_snapshot(cpu_tracker, cfg=None):
    cfg = cfg or DEFAULT_AGENT_CONFIG
    features = cfg.get("features", {})
    node_cfg = cfg.get("nodes", {}).get("primary", {})
    db_cfg = cfg.get("database", {})
    paths = cfg.get("paths", {})

    mount = paths.get("disk_mount", "/")
    du = shutil.disk_usage(mount)
    if hasattr(os, "getloadavg"):
        load1, load5, load15 = os.getloadavg()
    else:  # pragma: no cover
        load1, load5, load15 = 0.0, 0.0, 0.0

    svc_names = list(node_cfg.get("services") or [])
    svcs = read_services(svc_names) if svc_names else {}

    wg_data = None
    if features.get("enable_wireguard", True):
        wg_data = read_wg(node_cfg.get("wireguard_interface", "wg0"))

    containers = read_docker() if features.get("enable_docker", True) else []

    maria_data = None
    if features.get("enable_mariadb", True):
        maria_data = read_mariadb_primary(db_cfg.get("mariadb_command", "mariadb"))

    pg_data = None
    if features.get("enable_postgres", True):
        pg_data = read_pg_primary(db_cfg)

    lsyncd_data = None
    if features.get("enable_lsyncd", True):
        lsyncd_state = svcs.get("lsyncd")
        if lsyncd_state is None:
            lsyncd_state = read_services(["lsyncd"]).get("lsyncd")
        lsyncd_data = {
            "active": lsyncd_state == "active",
            "recent_log": [ln.rstrip("\r\n") for ln in tail_file(node_cfg.get("lsyncd_log", "/var/log/lsyncd.log"), 6)],
        }

    fallback_last = ""
    if features.get("enable_restic", True):
        marker = node_cfg.get("backup_fallback_marker", "vps-backup-fallback")
        raw_lines = [ln.rstrip("\r\n") for ln in tail_file(paths.get("backup_log_file", "/var/log/vps-ha-backup.log"), 40)]
        matches = [ln for ln in raw_lines if marker and marker in ln]
        fallback_last = matches[-1] if matches else ""

    fence_file = node_cfg.get("fence_file", "/etc/vps-ha/FENCED_BY_STANDBY")
    return {
        "ts": format_now(cfg),
        "epoch": int(time.time()),
        "role": node_cfg.get("role", "primary"),
        "hostname": socket.gethostname(),
        "cores": os.cpu_count() or 1,
        "uptime_sec": read_uptime(),
        "cpu_pct": cpu_tracker.pct(),
        "load": [round(load1, 2), round(load5, 2), round(load15, 2)],
        "memory": read_mem_swap(),
        "disk": {
            "mount": mount,
            "total_gib": round(du.total / (1024**3), 1),
            "used_gib": round(du.used / (1024**3), 1),
            "free_gib": round(du.free / (1024**3), 1),
            "pct": round(du.used * 100.0 / du.total, 1) if du.total else 0.0,
        },
        "wireguard": wg_data,
        "services": svcs,
        "containers": containers,
        "mariadb": maria_data,
        "postgres": pg_data,
        "lsyncd": lsyncd_data,
        "fenced": os.path.exists(fence_file) if fence_file else False,
        "backup_fallback_last": fallback_last,
    }


def make_handler(token, cache, lock, cfg=None):
    cfg = cfg or DEFAULT_AGENT_CONFIG
    healthz_enabled = bool(cfg.get("healthz_enabled", True))
    healthz_public = bool(cfg.get("healthz_public", False))
    expected_auth = f"Bearer {token}"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _send_json(self, code, obj):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self):
            auth = self.headers.get("Authorization", "")
            return hmac.compare_digest(auth, expected_auth)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/healthz" and healthz_enabled:
                if not healthz_public and not self._authorized():
                    return self._send_json(401, {"error": "unauthorized"})
                return self._send_json(200, {"status": "ok"})
            if not self._authorized():
                return self._send_json(401, {"error": "unauthorized"})
            if path == "/metrics":
                with lock:
                    return self._send_json(200, cache["data"])
            return self._send_json(404, {"error": "not_found"})

        def do_POST(self):
            return self._send_json(405, {"error": "method_not_allowed"})

        def do_PUT(self):
            return self._send_json(405, {"error": "method_not_allowed"})

        def do_DELETE(self):
            return self._send_json(405, {"error": "method_not_allowed"})

    return Handler


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only HA metrics agent")
    parser.add_argument("--env", default=os.environ.get("MONITOR_ENV", DEFAULT_ENV_PATH), help="Path to monitor.env")
    parser.add_argument("--config", default=None, help="Path to dashboard.json (optional)")
    parser.add_argument("--allow-public-bind", action="store_true", help="Explicitly allow binding to non-private or wildcard IPs")
    parser.add_argument("--check-config", action="store_true", help="Validate environment/config and exit")
    args = parser.parse_args(argv)

    env_cfg = load_env(args.env)
    cfg_path = args.config or env_cfg.get("AGENT_CONFIG") or DEFAULT_CONFIG_PATH
    cfg = load_config(cfg_path)

    tz = cfg.get("timezone", "UTC")
    os.environ["TZ"] = tz
    if hasattr(time, "tzset"):
        time.tzset()

    token = validate_token(env_cfg.get("MONITOR_TOKEN", ""))
    allow_public = args.allow_public_bind or parse_bool(env_cfg.get("AGENT_ALLOW_PUBLIC_BIND"), False)
    host = validate_bind_address(env_cfg.get("AGENT_BIND", "10.99.0.1"), allow_public_bind=allow_public)
    port = int(env_cfg.get("AGENT_PORT", "9101"))
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid AGENT_PORT: {port}")

    if args.check_config:
        print(f"OK: agent config valid (bind={host}:{port}, allow_public={allow_public})")
        return 0

    refresh_sec = max(2, int(cfg.get("refresh", {}).get("metrics_interval_sec", 10)))
    cpu = CpuTracker()
    time.sleep(0.3)
    cache = {"data": collect_snapshot(cpu, cfg)}
    lock = threading.Lock()

    def refresher():
        while True:
            time.sleep(refresh_sec)
            try:
                snap = collect_snapshot(cpu, cfg)
                with lock:
                    cache["data"] = snap
            except Exception as exc:
                print(f"refresh error: {exc}", flush=True)

    threading.Thread(target=refresher, daemon=True).start()

    handler = make_handler(token, cache, lock, cfg)
    srv = ThreadingHTTPServer((host, port), handler)
    print(f"vps-ha-agent listening on {host}:{port}", flush=True)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
