#!/usr/bin/env python3
"""Universal HA Monitoring Dashboard Hub (Python 3 stdlib only, zero external deps).

Supports Active-Passive 2-node HA monitoring as well as single_node mode,
driven entirely by /etc/vps-ha/dashboard.json and /etc/vps-ha/monitor.env.
"""
import argparse
import base64
import collections
import datetime
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None

DEFAULT_ENV_PATH = "/etc/vps-ha/monitor.env"
DEFAULT_CONFIG_PATH = "/etc/vps-ha/dashboard.json"

PBKDF2_DEFAULT_ITERS = 260000
PBKDF2_MIN_ITERS = 10000
PBKDF2_MAX_ITERS = 2000000

FEATURE_KEYS = (
    "enable_ha_monitor",
    "enable_mariadb",
    "enable_postgres",
    "enable_lsyncd",
    "enable_docker",
    "enable_restic",
    "enable_wireguard",
)

DEFAULT_CONFIG = {
    "title": "VPS HA Command Center",
    "mode": "active_passive",
    "timezone": "UTC",
    "timezone_label": "UTC",
    "healthz_enabled": True,
    "healthz_public": False,
    "refresh": {
        "metrics_interval_sec": 10,
        "apps_interval_sec": 60,
        "restic_interval_sec": 1800,
        "history_points": 60,
        "ui_default_ms": 10000,
    },
    "nodes": {
        "primary": {
            "label": "VPS Primary",
            "public_ip": "203.0.113.10",
            "private_ip": "10.99.0.1",
            "agent_url": "http://10.99.0.1:9101/metrics",
            "description": "Active production node",
            "role": "primary",
            "services": ["docker", "mariadb", "lsyncd", "wg-quick@wg0", "fail2ban", "cron"],
            "wireguard_interface": "wg0",
            "fence_file": "/etc/vps-ha/FENCED_BY_STANDBY",
            "lsyncd_log": "/var/log/lsyncd.log",
            "backup_fallback_marker": "vps-backup-fallback",
        },
        "standby": {
            "label": "VPS Standby",
            "public_ip": "203.0.113.20",
            "private_ip": "10.99.0.2",
            "description": "Standby HA node & monitoring hub",
            "role": "standby",
            "services": ["docker", "mariadb", "vps-ha-monitor.timer", "wg-quick@wg0", "fail2ban", "cron", "nginx"],
            "wireguard_interface": "wg0",
        },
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
        "ha_state_file": "/var/lib/vps-ha/state",
        "ha_health_file": "/run/vps-ha-health.json",
        "ha_log_file": "/var/log/vps-ha.log",
        "ha_log_tail_lines": 25,
        "backup_log_file": "/var/log/vps-ha-backup.log",
        "backup_done_keyword": "BACKUP OK",
        "backup_error_keywords": ["FAILED", "ERROR:"],
        "backup_primary_schedule": "02:00",
        "backup_fallback_schedule": "03:30",
        "restic_repo": "rclone:gdrive:VPS_HA_Backup/restic-repo",
        "restic_password_file": "/etc/restic/repo.pass",
        "rclone_config": "/etc/restic/rclone.conf",
        "restic_max_snapshots": 10,
        "restic_no_cache": False,
        "disk_mount": "/",
    },
    "domains": [],
    "ha_monitor": {
        "failover_state_value": "ACTIVE_FAILOVER",
        "default_state_value": "STANDBY",
        "fail_threshold": 3,
        "monitor_timer_unit": "vps-ha-monitor.timer",
        "probe_primary_label": "Primary App",
        "probe_secondary_label": "Host / Proxy",
    },
    "security": {
        "rate_limit_max_fails": 15,
        "rate_limit_window_sec": 300,
        "trusted_proxy_cidrs": ["127.0.0.1/32", "::1/128", "172.16.0.0/12"],
        "ssl_warn_days": 30,
        "ssl_crit_days": 14,
        "request_timeout_sec": 6,
        "agent_timeout_sec": 4,
    },
}

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Content-Security-Policy": (
        "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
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


def validate_config(cfg):
    errors = []
    if not isinstance(cfg, dict):
        return ["Configuration must be a JSON object"]

    mode = cfg.get("mode")
    if mode not in ("active_passive", "single_node"):
        errors.append(f"Invalid mode {mode!r}; expected 'active_passive' or 'single_node'")

    refresh = cfg.get("refresh", {})
    for key in ("metrics_interval_sec", "apps_interval_sec", "restic_interval_sec", "history_points"):
        val = refresh.get(key)
        if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
            errors.append(f"refresh.{key} must be a positive integer")
    ui_ms = refresh.get("ui_default_ms")
    if not isinstance(ui_ms, int) or isinstance(ui_ms, bool) or ui_ms < 0:
        errors.append("refresh.ui_default_ms must be a non-negative integer")

    features = cfg.get("features", {})
    for key in FEATURE_KEYS:
        if key in features and not isinstance(features[key], bool):
            errors.append(f"features.{key} must be a boolean")

    if mode == "active_passive":
        agent_url = cfg.get("nodes", {}).get("primary", {}).get("agent_url", "")
        if not (isinstance(agent_url, str) and agent_url.startswith(("http://", "https://"))):
            errors.append("nodes.primary.agent_url must start with http:// or https:// in active_passive mode")

    db_cfg = cfg.get("database", {})
    if db_cfg.get("postgres_mode") not in ("docker", "local"):
        errors.append("database.postgres_mode must be 'docker' or 'local'")

    domains = cfg.get("domains", [])
    if not isinstance(domains, list):
        errors.append("domains must be a list")
    else:
        for i, item in enumerate(domains):
            if not isinstance(item, dict):
                errors.append(f"domains[{i}] must be an object")
                continue
            if not item.get("label") or not isinstance(item.get("label"), str):
                errors.append(f"domains[{i}].label must be a non-empty string")
            dom = item.get("domain", "")
            if not isinstance(dom, str) or not dom or "/" in dom or " " in dom:
                errors.append(f"domains[{i}].domain is invalid: {dom!r}")
            path = item.get("path", "/")
            if not isinstance(path, str) or not path.startswith("/"):
                errors.append(f"domains[{i}].path must start with '/'")
            group = item.get("group", "prod")
            if group not in ("prod", "admin"):
                errors.append(f"domains[{i}].group must be 'prod' or 'admin'")

    sec = cfg.get("security", {})
    for cidr in sec.get("trusted_proxy_cidrs", []):
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            errors.append(f"security.trusted_proxy_cidrs contains invalid CIDR: {cidr!r}")

    for key in ("rate_limit_max_fails", "rate_limit_window_sec", "request_timeout_sec", "agent_timeout_sec"):
        val = sec.get(key)
        if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
            errors.append(f"security.{key} must be a positive integer")

    max_snaps = cfg.get("paths", {}).get("restic_max_snapshots", 10)
    if not isinstance(max_snaps, int) or isinstance(max_snaps, bool) or max_snaps <= 0:
        errors.append("paths.restic_max_snapshots must be a positive integer")

    return errors


def load_config(path):
    if not path or not os.path.exists(path):
        raise FileNotFoundError(f"Dashboard config not found: {path}")
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    if not isinstance(raw, dict):
        raise ValueError("Configuration root must be a JSON object")
    cfg = deep_merge(DEFAULT_CONFIG, raw)
    errs = validate_config(cfg)
    if errs:
        raise ValueError("Invalid configuration: " + "; ".join(errs))
    return cfg


def hash_password(password, iterations=PBKDF2_DEFAULT_ITERS):
    if not password:
        raise ValueError("Password cannot be empty")
    if not (PBKDF2_MIN_ITERS <= iterations <= PBKDF2_MAX_ITERS):
        raise ValueError(f"Iterations must be between {PBKDF2_MIN_ITERS} and {PBKDF2_MAX_ITERS}")
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_pbkdf2(password, stored):
    try:
        if not isinstance(password, str) or not isinstance(stored, str):
            return False
        alg, iters_s, salt_hex, hash_hex = stored.split("$", 3)
        if alg != "pbkdf2_sha256":
            return False
        iters = int(iters_s)
        if not (PBKDF2_MIN_ITERS <= iters <= PBKDF2_MAX_ITERS):
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        if not salt or not expected:
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def _normalize_ip(raw):
    try:
        ip = ipaddress.ip_address((raw or "").strip())
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        return None


def compile_trusted_proxies(cidrs):
    nets = []
    for c in cidrs or ():
        try:
            nets.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            continue
    return nets


def is_trusted_proxy(ip_str, trusted_nets):
    ip = _normalize_ip(ip_str)
    if ip is None:
        return False
    return any(ip in net for net in trusted_nets)


def resolve_client_ip(peer_ip, headers, trusted_nets):
    """Return real client IP only when peer_ip is inside trusted_proxy_cidrs."""
    if not is_trusted_proxy(peer_ip, trusted_nets):
        return peer_ip

    cf_ip = headers.get("CF-Connecting-IP", "")
    if _normalize_ip(cf_ip) is not None:
        return str(_normalize_ip(cf_ip))

    real_ip = headers.get("X-Real-IP", "")
    if _normalize_ip(real_ip) is not None:
        return str(_normalize_ip(real_ip))

    xff = headers.get("X-Forwarded-For", "")
    if xff:
        candidates = [part.strip() for part in xff.split(",") if part.strip()]
        for part in reversed(candidates):
            parsed = _normalize_ip(part)
            if parsed is None:
                continue
            if not any(parsed in net for net in trusted_nets):
                return str(parsed)
        if candidates and _normalize_ip(candidates[0]) is not None:
            return str(_normalize_ip(candidates[0]))

    return peer_ip


class RateLimiter:
    """Thread-safe bounded sliding-window rate limiter per client IP."""

    def __init__(self, max_fails=15, window_sec=300, max_keys=4096):
        self.max_fails = max_fails
        self.window_sec = window_sec
        self.max_keys = max_keys
        self._lock = threading.Lock()
        self._fails = {}

    def _prune_ip(self, ip, now):
        hist = [t for t in self._fails.get(ip, ()) if now - t < self.window_sec]
        if hist:
            self._fails[ip] = hist
        else:
            self._fails.pop(ip, None)
        return hist

    def is_limited(self, ip, now=None):
        now = time.time() if now is None else now
        with self._lock:
            hist = self._prune_ip(ip, now)
            return len(hist) >= self.max_fails

    def record_failure(self, ip, now=None):
        now = time.time() if now is None else now
        with self._lock:
            hist = self._prune_ip(ip, now)
            if ip not in self._fails and len(self._fails) >= self.max_keys:
                oldest_ip = min(self._fails, key=lambda k: self._fails[k][-1])
                self._fails.pop(oldest_ip, None)
            hist.append(now)
            self._fails[ip] = hist

    def reset(self, ip):
        with self._lock:
            self._fails.pop(ip, None)


def get_tz(cfg):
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
    return tz_obj, tz_label


def format_now(cfg):
    tz_obj, tz_label = get_tz(cfg)
    return f"{datetime.datetime.now(tz_obj).strftime('%Y-%m-%d %H:%M:%S')} {tz_label}"


def run_cmd(args, timeout=5, env=None):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env)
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
        return sum(parts), parts[3] + parts[4]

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


def read_wg(interface="wg0"):
    rc, out = run_cmd(["wg", "show", interface, "dump"], timeout=3)
    if rc != 0 or not out:
        return {"up": False, "interface": interface, "peers": []}
    now = int(time.time())
    peers = []
    for ln in out.splitlines()[1:]:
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
    for ln in out.splitlines():
        try:
            d = json.loads(ln)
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
        for ln in out2.splitlines():
            try:
                s = json.loads(ln)
                name = s.get("Name", "")
                if name in items:
                    items[name]["cpu_pct"] = float((s.get("CPUPerc") or "0").replace("%", "").strip() or 0)
                    mu = (s.get("MemUsage") or "").split("/")[0]
                    items[name]["mem_mib"] = parse_mem_to_mib(mu) or 0.0
            except Exception:
                continue
    return sorted(items.values(), key=lambda x: x["name"])


def read_mariadb_replica(mariadb_cmd="mariadb"):
    rc, out = run_cmd([mariadb_cmd, "-e", "SHOW SLAVE STATUS\\G SHOW VARIABLES LIKE 'read_only';"], timeout=4)
    if rc != 0:
        return {"ok": False, "role": "replica", "error": out[:200]}
    kv = {}
    ro = ""
    for ln in out.splitlines():
        if ln.startswith("read_only\t"):
            ro = ln.split("\t", 1)[1].strip()
        elif ":" in ln and not ln.startswith("*"):
            k, v = ln.split(":", 1)
            kv[k.strip()] = v.strip()
    sbm = kv.get("Seconds_Behind_Master", "")
    return {
        "ok": kv.get("Slave_IO_Running") == "Yes" and kv.get("Slave_SQL_Running") == "Yes",
        "role": "replica",
        "io_running": kv.get("Slave_IO_Running", ""),
        "sql_running": kv.get("Slave_SQL_Running", ""),
        "seconds_behind": int(sbm) if sbm.isdigit() else None,
        "using_gtid": kv.get("Using_Gtid", ""),
        "gtid_pos": kv.get("Gtid_IO_Pos", ""),
        "last_error": kv.get("Last_Error", ""),
        "read_only": ro,
    }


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


def _psql_cmd(db_cfg, sql):
    mode = db_cfg.get("postgres_mode", "docker")
    user = db_cfg.get("postgres_user", "postgres")
    psql = db_cfg.get("postgres_command", "psql")
    if mode == "local":
        return [psql, "-U", user, "-AtF", "|", "-c", sql]
    container = db_cfg.get("postgres_container", "central-postgres")
    return ["docker", "exec", container, psql, "-U", user, "-AtF", "|", "-c", sql]


def read_pg_replica(db_cfg=None):
    db_cfg = db_cfg or {}
    sql = (
        "SELECT pg_is_in_recovery(), COALESCE(pg_last_wal_receive_lsn()::text,''), "
        "COALESCE(pg_last_wal_replay_lsn()::text,''), "
        "COALESCE(pg_wal_lsn_diff(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn())::bigint, 0), "
        "COALESCE(EXTRACT(EPOCH FROM (now() - pg_last_xact_replay_timestamp()))::bigint, -1);"
    )
    rc, out = run_cmd(_psql_cmd(db_cfg, sql), timeout=5)
    if rc != 0 or not out:
        return {"ok": False, "role": "replica", "error": out[:200]}
    p = out.splitlines()[0].split("|")
    if len(p) < 5:
        return {"ok": False, "role": "replica", "error": out[:200]}
    return {
        "ok": True,
        "role": "hot_standby" if p[0] == "t" else "primary_promoted",
        "in_recovery": p[0] == "t",
        "receive_lsn": p[1],
        "replay_lsn": p[2],
        "lag_bytes": int(p[3]) if p[3].lstrip("-").isdigit() else None,
        "idle_since_last_xact_sec": int(p[4]) if p[4].lstrip("-").isdigit() else None,
    }


def read_pg_primary(db_cfg=None):
    db_cfg = db_cfg or {}
    sql = (
        "SELECT client_addr, state, sync_state, COALESCE(replay_lag::text,''), "
        "sent_lsn::text, replay_lsn::text, "
        "COALESCE(pg_wal_lsn_diff(sent_lsn, replay_lsn)::bigint, 0) "
        "FROM pg_stat_replication;"
    )
    rc, out = run_cmd(_psql_cmd(db_cfg, sql), timeout=5)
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


def read_json_file(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def read_text_file(path, default=""):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except Exception:
        return default


def tail_file(path, n=25):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return [ln.rstrip("\r\n") for ln in collections.deque(f, maxlen=n)]
    except Exception:
        return []


def collect_local(cpu_tracker, cfg):
    features = cfg.get("features", {})
    mode = cfg.get("mode", "active_passive")
    local_key = "primary" if mode == "single_node" else "standby"
    node_cfg = cfg.get("nodes", {}).get(local_key, {})
    db_cfg = cfg.get("database", {})
    paths = cfg.get("paths", {})

    mount = paths.get("disk_mount", "/")
    du = shutil.disk_usage(mount)
    if hasattr(os, "getloadavg"):
        load1, load5, load15 = os.getloadavg()
    else:  # pragma: no cover
        load1, load5, load15 = 0.0, 0.0, 0.0
    with open("/proc/uptime", "r", encoding="utf-8") as f:
        up = int(float(f.read().split()[0]))

    svc_names = list(node_cfg.get("services") or [])
    svcs = read_services(svc_names) if svc_names else {}

    wg_data = None
    if features.get("enable_wireguard", True):
        wg_data = read_wg(node_cfg.get("wireguard_interface", "wg0"))

    containers = read_docker() if features.get("enable_docker", True) else []

    maria_data = None
    if features.get("enable_mariadb", True):
        cmd = db_cfg.get("mariadb_command", "mariadb")
        maria_data = read_mariadb_primary(cmd) if mode == "single_node" else read_mariadb_replica(cmd)

    pg_data = None
    if features.get("enable_postgres", True):
        pg_data = read_pg_primary(db_cfg) if mode == "single_node" else read_pg_replica(db_cfg)

    return {
        "ts": format_now(cfg),
        "epoch": int(time.time()),
        "role": "single_node" if mode == "single_node" else "standby",
        "hostname": socket.gethostname(),
        "cores": os.cpu_count() or 1,
        "uptime_sec": up,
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
    }


def fetch_primary(url, token, timeout=4):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            data["reachable"] = True
            return data
    except Exception as exc:
        return {"reachable": False, "error": str(exc)[:180]}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check_domain(label, domain, path, group, timeout=6):
    t0 = time.monotonic()
    http_code = 0
    err = ""
    url = f"https://{domain}{path}"
    opener = urllib.request.build_opener(_NoRedirectHandler())
    req = urllib.request.Request(url, headers={"User-Agent": "vps-ha-monitor/1.0"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            http_code = int(resp.getcode())
    except urllib.error.HTTPError as exc:
        http_code = int(exc.code)
    except Exception as exc:
        err = str(exc)[:80]
    ms = int((time.monotonic() - t0) * 1000)

    ssl_days = None
    ssl_expiry = ""
    ssl_issuer = ""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=min(5, timeout)) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                na = cert.get("notAfter")
                if na:
                    dt = datetime.datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
                    ssl_expiry = dt.strftime("%Y-%m-%d")
                    ssl_days = int((dt - datetime.datetime.now(datetime.timezone.utc)).total_seconds() // 86400)
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                ssl_issuer = issuer.get("organizationName") or issuer.get("commonName") or ""
    except Exception as exc:
        if not err:
            err = f"ssl:{str(exc)[:60]}"

    ok = (200 <= http_code < 400) or (group == "admin" and http_code in (401, 403))
    return {
        "label": label,
        "domain": domain,
        "path": path,
        "group": group,
        "ok": ok,
        "http_code": http_code,
        "latency_ms": ms,
        "ssl_days": ssl_days,
        "ssl_expiry": ssl_expiry,
        "ssl_issuer": ssl_issuer,
        "error": err,
    }


def parse_backup_log(cfg):
    paths = cfg.get("paths", {})
    tz_obj, _ = get_tz(cfg)
    today_tag = f"daily-{datetime.datetime.now(tz_obj).strftime('%Y-%m-%d')}"
    done_kw = paths.get("backup_done_keyword", "BACKUP OK")
    err_kws = paths.get("backup_error_keywords") or ["FAILED", "ERROR:"]
    lines = tail_file(paths.get("backup_log_file", "/var/log/vps-ha-backup.log"), 160)
    done_today = any(today_tag in ln and done_kw in ln for ln in lines)
    last_done = next((ln for ln in reversed(lines) if done_kw in ln), "")
    last_err = next((ln for ln in reversed(lines) if any(k in ln for k in err_kws)), "")
    return {
        "today_tag": today_tag,
        "log_done_today": done_today,
        "last_done_line": last_done,
        "last_error_line": last_err,
    }


def query_restic(cfg):
    paths = cfg.get("paths", {})
    tz_obj, tz_label = get_tz(cfg)
    checked_at = format_now(cfg)
    repo = paths.get("restic_repo", "")
    pass_file = paths.get("restic_password_file", "")
    rclone_conf = paths.get("rclone_config", "")
    max_snaps = int(paths.get("restic_max_snapshots", 10))
    no_cache = bool(paths.get("restic_no_cache", False))

    env = os.environ.copy()
    if rclone_conf:
        env["RCLONE_CONFIG"] = rclone_conf

    cmd = ["restic", "-r", repo, "--password-file", pass_file]
    if no_cache:
        cmd.append("--no-cache")
    cmd.extend(["snapshots", "--json"])

    rc, out = run_cmd(cmd, timeout=45, env=env)
    if rc != 0:
        return {"ok": False, "error": out[:200], "checked_at": checked_at}
    try:
        snaps = json.loads(out) or []
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:120], "checked_at": checked_at}

    today_tag = f"daily-{datetime.datetime.now(tz_obj).strftime('%Y-%m-%d')}"
    cleaned = []
    for s in sorted(snaps, key=lambda x: x.get("time", ""), reverse=True):
        t_raw = s.get("time", "")
        try:
            dt = datetime.datetime.fromisoformat(t_raw.replace("Z", "+00:00"))
            dt_local = dt.astimezone(tz_obj)
            t_fmt = f"{dt_local.strftime('%Y-%m-%d %H:%M')} {tz_label}"
        except Exception:
            t_fmt = t_raw[:19]
        raw_tags = s.get("tags") or []
        tags = [str(t) for t in raw_tags if t is not None and str(t).strip()]
        cleaned.append({
            "id": s.get("short_id") or (s.get("id", "")[:8]),
            "time_display": t_fmt,
            "hostname": s.get("hostname", ""),
            "tags": tags,
            "paths_count": len(s.get("paths") or []),
        })
    has_today = any(today_tag in c["tags"] for c in cleaned)
    return {
        "ok": True,
        "checked_at": checked_at,
        "count": len(cleaned),
        "today_tag": today_tag,
        "today_verified": has_today,
        "snapshots": cleaned[:max_snaps],
    }


def build_ui_meta(cfg):
    nodes = cfg.get("nodes", {})
    ha_mon = cfg.get("ha_monitor", {})
    paths = cfg.get("paths", {})
    sec = cfg.get("security", {})
    return {
        "title": cfg.get("title", "VPS HA Command Center"),
        "mode": cfg.get("mode", "active_passive"),
        "timezone_label": get_tz(cfg)[1],
        "ui_default_ms": cfg.get("refresh", {}).get("ui_default_ms", 10000),
        "features": cfg.get("features", {}),
        "nodes": {
            "primary": {
                "label": nodes.get("primary", {}).get("label", "VPS Primary"),
                "public_ip": nodes.get("primary", {}).get("public_ip", "-"),
                "private_ip": nodes.get("primary", {}).get("private_ip", "-"),
                "description": nodes.get("primary", {}).get("description", ""),
            },
            "standby": {
                "label": nodes.get("standby", {}).get("label", "VPS Standby"),
                "public_ip": nodes.get("standby", {}).get("public_ip", "-"),
                "private_ip": nodes.get("standby", {}).get("private_ip", "-"),
                "description": nodes.get("standby", {}).get("description", ""),
            },
        },
        "ha_monitor": {
            "failover_state_value": ha_mon.get("failover_state_value", "ACTIVE_FAILOVER"),
            "default_state_value": ha_mon.get("default_state_value", "STANDBY"),
            "fail_threshold": ha_mon.get("fail_threshold", 3),
            "monitor_timer_unit": ha_mon.get("monitor_timer_unit", "vps-ha-monitor.timer"),
            "probe_primary_label": ha_mon.get("probe_primary_label", "Primary App"),
            "probe_secondary_label": ha_mon.get("probe_secondary_label", "Host / Proxy"),
        },
        "paths": {
            "ha_log_file": paths.get("ha_log_file", "/var/log/vps-ha.log"),
            "ha_log_tail_lines": paths.get("ha_log_tail_lines", 25),
            "backup_primary_schedule": paths.get("backup_primary_schedule", "02:00"),
            "backup_fallback_schedule": paths.get("backup_fallback_schedule", "03:30"),
            "restic_max_snapshots": paths.get("restic_max_snapshots", 10),
        },
        "security": {
            "ssl_warn_days": sec.get("ssl_warn_days", 30),
            "ssl_crit_days": sec.get("ssl_crit_days", 14),
        },
    }


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VPS HA Command Center</title>
<style>
  :root{
    --bg:#080d1a; --surface:#111827; --surface2:#0f172a; --line:rgba(148,163,184,.16);
    --text:#e5edf7; --muted:#94a3b8; --ok:#10b981; --ok-bg:rgba(16,185,129,.14);
    --warn:#f59e0b; --warn-bg:rgba(245,158,11,.14); --bad:#ef4444; --bad-bg:rgba(239,68,68,.15);
    --info:#38bdf8; --info-bg:rgba(56,189,248,.14); --note:#c084fc; --note-bg:rgba(192,132,252,.15);
  }
  *{box-sizing:border-box}
  body{
    margin:0; font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
    background:radial-gradient(1200px 600px at 15% -10%, rgba(56,189,248,.11), transparent 55%),
               radial-gradient(1000px 500px at 90% 0%, rgba(16,185,129,.09), transparent 50%),
               var(--bg);
    color:var(--text); min-height:100vh; padding:18px;
  }
  .mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-variant-numeric:tabular-nums}
  .hidden{display:none!important}
  .wrap{max-width:1380px; margin:0 auto}
  header{
    display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px;
    padding:14px 18px; border:1px solid var(--line); border-radius:16px;
    background:rgba(17,24,39,.82); backdrop-filter:blur(10px); margin-bottom:16px;
  }
  .brand{display:flex; align-items:center; gap:12px}
  .pulse{width:12px; height:12px; border-radius:50%; background:var(--ok); box-shadow:0 0 0 0 rgba(16,185,129,.6); animation:pulse 2.2s infinite}
  .pulse.warn{background:var(--warn); box-shadow:0 0 0 0 rgba(245,158,11,.6)}
  .pulse.bad{background:var(--bad); box-shadow:0 0 0 0 rgba(239,68,68,.6)}
  @keyframes pulse{0%{box-shadow:0 0 0 0 rgba(16,185,129,.55)}70%{box-shadow:0 0 0 9px rgba(16,185,129,0)}100%{box-shadow:0 0 0 0 rgba(16,185,129,0)}}
  h1{font-size:1.1rem; margin:0; letter-spacing:.01em}
  .sub{font-size:.78rem; color:var(--muted)}
  .controls{display:flex; flex-wrap:wrap; align-items:center; gap:8px}
  select,button{
    background:var(--surface2); color:var(--text); border:1px solid var(--line);
    border-radius:10px; padding:7px 12px; font-size:.8rem; cursor:pointer;
  }
  button:hover,select:hover{border-color:rgba(148,163,184,.4)}
  .pill{display:inline-flex; align-items:center; gap:6px; padding:4px 10px; border-radius:999px; font-size:.74rem; font-weight:600; letter-spacing:.02em; border:1px solid transparent}
  .pill.ok{color:#6ee7b7; background:var(--ok-bg); border-color:rgba(16,185,129,.35)}
  .pill.warn{color:#fcd34d; background:var(--warn-bg); border-color:rgba(245,158,11,.35)}
  .pill.bad{color:#fca5a5; background:var(--bad-bg); border-color:rgba(239,68,68,.38)}
  .pill.info{color:#7dd3fc; background:var(--info-bg); border-color:rgba(56,189,248,.35)}
  .pill.note{color:#e9d5ff; background:var(--note-bg); border-color:rgba(192,132,252,.35)}
  .tags{display:flex; flex-wrap:wrap; gap:4px}
  .tag{display:inline-block; padding:2px 7px; border-radius:6px; font-size:.69rem; font-weight:600; border:1px solid var(--line); background:rgba(148,163,184,.12); color:#cbd5e1}
  .tag.daily{color:#6ee7b7; background:var(--ok-bg); border-color:rgba(16,185,129,.3)}
  .tag.manual{color:#fcd34d; background:var(--warn-bg); border-color:rgba(245,158,11,.35)}
  .tag.note{color:#e9d5ff; background:var(--note-bg); border-color:rgba(192,132,252,.35)}
  .tag.fallback{color:#7dd3fc; background:var(--info-bg); border-color:rgba(56,189,248,.35)}
  .tag.perm{color:#e2e8f0; background:rgba(148,163,184,.2); border-color:rgba(148,163,184,.4)}
  .grid{display:grid; grid-template-columns:repeat(12,1fr); gap:16px}
  .card{
    background:rgba(17,24,39,.88); border:1px solid var(--line); border-radius:16px;
    padding:16px 18px; grid-column:span 12; box-shadow:0 10px 30px rgba(0,0,0,.22);
  }
  @media(min-width:980px){.span-6{grid-column:span 6}.span-7{grid-column:span 7}.span-5{grid-column:span 5}.span-12{grid-column:span 12}}
  .card-head{display:flex; align-items:center; justify-content:space-between; gap:10px; margin-bottom:14px; padding-bottom:10px; border-bottom:1px solid var(--line)}
  .card-title{font-size:.92rem; font-weight:700; display:flex; align-items:center; gap:8px}
  .kpis{display:grid; grid-template-columns:repeat(auto-fit,minmax(135px,1fr)); gap:10px; margin-bottom:14px}
  .kpi{background:var(--surface2); border:1px solid var(--line); border-radius:12px; padding:10px 12px}
  .kpi .k{font-size:.7rem; color:var(--muted); text-transform:uppercase; letter-spacing:.05em}
  .kpi .v{font-size:1.05rem; font-weight:700; margin-top:4px}
  .chips{display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px}
  .logbox{
    background:#060a14; border:1px solid var(--line); border-radius:12px; padding:10px 12px;
    max-height:220px; overflow:auto; font-size:.74rem; line-height:1.5;
  }
  .logline{white-space:pre-wrap; word-break:break-word; color:#cbd5e1}
  .logline.warn{color:#fcd34d}
  .logline.bad{color:#fca5a5}
  .logline.ok{color:#6ee7b7}
  .servers{display:grid; grid-template-columns:1fr; gap:14px}
  @media(min-width:760px){.servers.dual{grid-template-columns:1fr 1fr}}
  .srv{background:var(--surface2); border:1px solid var(--line); border-radius:14px; padding:14px}
  .srv-head{display:flex; justify-content:space-between; align-items:flex-start; gap:8px; margin-bottom:12px}
  .meter{margin-bottom:10px}
  .meter-top{display:flex; justify-content:space-between; font-size:.76rem; margin-bottom:4px}
  .bar{height:8px; background:rgba(148,163,184,.16); border-radius:99px; overflow:hidden}
  .fill{height:100%; background:linear-gradient(90deg,#38bdf8,#10b981); border-radius:99px; transition:width .35s}
  .fill.warn{background:linear-gradient(90deg,#f59e0b,#fbbf24)}
  .fill.bad{background:linear-gradient(90deg,#ef4444,#f87171)}
  .sparks{display:grid; grid-template-columns:1fr 1fr; gap:8px; margin:10px 0}
  .spark{background:rgba(8,13,26,.65); border:1px solid var(--line); border-radius:10px; padding:6px 8px}
  .spark svg{width:100%; height:36px; display:block}
  table{width:100%; border-collapse:collapse; font-size:.78rem}
  th,td{padding:8px 8px; text-align:left; border-bottom:1px solid rgba(148,163,184,.1); vertical-align:middle}
  th{color:var(--muted); font-size:.7rem; text-transform:uppercase; letter-spacing:.05em}
  tr:last-child td{border-bottom:none}
  .muted{color:var(--muted)}
  .rep-grid{display:grid; grid-template-columns:repeat(auto-fit,minmax(230px,1fr)); gap:12px}
  .rep-box{background:var(--surface2); border:1px solid var(--line); border-radius:12px; padding:12px}
  .rep-row{display:flex; justify-content:space-between; gap:8px; font-size:.78rem; padding:3px 0}
  .scroll-x{overflow-x:auto}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div id="hdrDot" class="pulse"></div>
      <div>
        <h1 id="hdrTitle">VPS HA Command Center</h1>
        <div class="sub mono" id="hdrSub">Loading telemetry...</div>
      </div>
    </div>
    <div class="controls">
      <span id="overallPill" class="pill info">LOADING</span>
      <select id="refreshSel" aria-label="Refresh interval">
        <option value="5000">Auto 5s</option>
        <option value="10000" selected>Auto 10s</option>
        <option value="30000">Auto 30s</option>
        <option value="0">Pause</option>
      </select>
      <button id="btnRefresh" type="button">Refresh</button>
    </div>
  </header>

  <main class="grid">
    <!-- Panel 1: HA & Failover -->
    <section class="card span-7" id="panelHa">
      <div class="card-head">
        <div class="card-title">1. HA &amp; Failover Status</div>
        <span id="haStatePill" class="pill info">-</span>
      </div>
      <div class="kpis" id="haKpis"></div>
      <div class="sub" style="margin-bottom:6px">Multi-Path Health Probe (Anti Split-Brain)</div>
      <div class="chips" id="probeChips"></div>
      <div class="sub" id="probeDetail" style="margin-bottom:12px">-</div>
      <div class="sub" style="margin-bottom:6px">Recent Log <span class="mono" id="haLogPath">-</span></div>
      <div class="logbox mono" id="haLogs"></div>
    </section>

    <!-- Panel 2: DB Replication & File Sync -->
    <section class="card span-5" id="panelRep">
      <div class="card-head">
        <div class="card-title">2. Replication &amp; File Sync</div>
        <span id="repPill" class="pill info">-</span>
      </div>
      <div class="rep-grid" id="repGrid"></div>
    </section>

    <!-- Panel 3: Server Resources -->
    <section class="card span-12" id="panelSrv">
      <div class="card-head">
        <div class="card-title" id="srvPanelTitle">3. Server Resources</div>
        <span class="sub mono" id="wgSummary">-</span>
      </div>
      <div class="servers dual" id="serversGrid"></div>
    </section>

    <!-- Panel 4A: Apps & SSL -->
    <section class="card span-7" id="panelApps">
      <div class="card-head">
        <div class="card-title">4A. Applications &amp; SSL</div>
        <span id="appsPill" class="pill info">-</span>
      </div>
      <div class="scroll-x">
        <table>
          <thead><tr><th>Service</th><th>Domain</th><th>HTTP</th><th>Latency</th><th>SSL</th></tr></thead>
          <tbody id="appsBody"></tbody>
        </table>
      </div>
    </section>

    <!-- Panel 4B: Restic Cloud Backup -->
    <section class="card span-5" id="panelBackup">
      <div class="card-head">
        <div class="card-title">4B. Cloud Backup (Restic)</div>
        <span id="bakPill" class="pill info">-</span>
      </div>
      <div id="bakBox"></div>
    </section>
  </main>
</div>

<script>
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
const fmtUp = sec => {
  if (sec == null) return "-";
  const d = Math.floor(sec/86400), h = Math.floor((sec%86400)/3600), m = Math.floor((sec%3600)/60);
  return (d ? d+"d " : "") + h + "h " + m + "m";
};
const fmtBytes = b => {
  if (b == null) return "-";
  if (b > 1073741824) return (b/1073741824).toFixed(2)+" GiB";
  if (b > 1048576) return (b/1048576).toFixed(1)+" MiB";
  if (b > 1024) return (b/1024).toFixed(1)+" KiB";
  return b+" B";
};
const pctClass = p => p >= 85 ? "bad" : p >= 70 ? "warn" : "";
const pillHtml = (cls, txt) => `<span class="pill ${cls}">${esc(txt)}</span>`;

function tagClass(t){
  const s = String(t || "").toLowerCase();
  if (s === "manual" || s.startsWith("manual-")) return "manual";
  if (s.startsWith("note-")) return "note";
  if (s === "fallback") return "fallback";
  if (s === "pre-migration") return "perm";
  if (s === "daily-auto" || s.startsWith("daily-")) return "daily";
  return "";
}

function renderTags(tags){
  if (!tags || !tags.length) return `<span class="muted">-</span>`;
  return `<div class="tags">${tags.map(t => `<span class="tag ${tagClass(t)} mono">${esc(t)}</span>`).join("")}</div>`;
}

function sparkSvg(vals, color, maxVal){
  if (!vals || vals.length < 2) return `<svg viewBox="0 0 120 36"></svg>`;
  const max = maxVal || Math.max(10, ...vals);
  const pts = vals.map((v,i) => {
    const x = (i/(vals.length-1))*120;
    const y = 33 - Math.min(1, Math.max(0, v/max))*29;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(" ");
  return `<svg viewBox="0 0 120 36" preserveAspectRatio="none">
    <polyline fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round" points="${pts}"/>
  </svg>`;
}

function renderServer(nodeMeta, s, hist, features){
  const title = nodeMeta.label || "Node";
  const ip = nodeMeta.public_ip || "-";
  const wgIp = nodeMeta.private_ip || "-";
  const note = nodeMeta.description || "";
  if (!s || s.reachable === false) {
    return `<div class="srv">
      <div class="srv-head"><div><strong>${esc(title)}</strong><div class="sub mono">${esc(ip)} · priv ${esc(wgIp)}</div></div>${pillHtml("bad","OFFLINE / UNREACHABLE")}</div>
      <div class="sub mono">${esc(s?.error || "Unable to reach metrics agent")}</div>
    </div>`;
  }
  const m = s.memory || {}, d = s.disk || {};
  let dockerHtml = "";
  if (features.enable_docker !== false) {
    const rows = (s.containers || []).map(c => {
      const st = c.state === "running" ? "ok" : (c.state === "exited" ? "info" : "warn");
      return `<tr>
        <td class="mono">${esc(c.name)}</td>
        <td>${pillHtml(st, c.state)}</td>
        <td class="mono">${c.state==="running" ? esc(c.mem_mib)+" MiB" : "-"}</td>
        <td class="mono">${c.state==="running" ? esc(c.cpu_pct)+"%" : "-"}</td>
      </tr>`;
    }).join("");
    dockerHtml = `<div class="scroll-x">
      <table><thead><tr><th>Container</th><th>Status</th><th>RAM</th><th>CPU</th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="muted">No containers</td></tr>'}</tbody></table>
    </div>`;
  }
  return `<div class="srv">
    <div class="srv-head">
      <div><strong>${esc(title)}</strong> <span class="sub">(${esc(s.hostname || "-")})</span>
        <div class="sub mono">${esc(ip)} · priv ${esc(wgIp)} · ${esc(s.cores)} vCPU · Up ${esc(fmtUp(s.uptime_sec))}</div>
        ${note ? `<div class="sub" style="margin-top:2px">${esc(note)}</div>` : ""}
      </div>
      ${pillHtml(s.fenced ? "bad" : "ok", s.fenced ? "FENCED" : "ONLINE")}
    </div>
    <div class="meter">
      <div class="meter-top"><span>CPU</span><span class="mono">${esc(s.cpu_pct)}% · load ${(s.load||[]).join(", ")}</span></div>
      <div class="bar"><div class="fill ${pctClass(s.cpu_pct)}" style="width:${Math.min(100,s.cpu_pct)}%"></div></div>
    </div>
    <div class="meter">
      <div class="meter-top"><span>RAM</span><span class="mono">${esc(m.mem_used_mib)} / ${esc(m.mem_total_mib)} MiB (${esc(m.mem_pct)}%) · avail ${esc(m.mem_avail_mib)} MiB</span></div>
      <div class="bar"><div class="fill ${pctClass(m.mem_pct)}" style="width:${Math.min(100,m.mem_pct)}%"></div></div>
    </div>
    <div class="meter">
      <div class="meter-top"><span>Swap</span><span class="mono">${esc(m.swap_used_mib)} / ${esc(m.swap_total_mib)} MiB (${esc(m.swap_pct)}%)</span></div>
      <div class="bar"><div class="fill ${pctClass(m.swap_pct)}" style="width:${Math.min(100,m.swap_pct)}%"></div></div>
    </div>
    <div class="meter">
      <div class="meter-top"><span>Disk (${esc(d.mount || "/")})</span><span class="mono">${esc(d.used_gib)} / ${esc(d.total_gib)} GiB (${esc(d.pct)}%) · free ${esc(d.free_gib)} GiB</span></div>
      <div class="bar"><div class="fill ${pctClass(d.pct)}" style="width:${Math.min(100,d.pct)}%"></div></div>
    </div>
    <div class="sparks">
      <div class="spark"><div class="sub">CPU trend</div>${sparkSvg(hist?.cpu,"#38bdf8",100)}</div>
      <div class="spark"><div class="sub">RAM trend (%)</div>${sparkSvg(hist?.ram,"#10b981",100)}</div>
    </div>
    ${dockerHtml}
  </div>`;
}

function setSpan(id, show, cls){
  const el = document.getElementById(id);
  el.classList.toggle("hidden", !show);
  el.classList.remove("span-5","span-6","span-7","span-12");
  if (show) el.classList.add(cls);
}

let timerInitialized = false;

function render(data){
  const meta = data.meta || {}, feat = meta.features || {};
  const isSingle = meta.mode === "single_node";
  const ha = data.ha || {}, h = ha.health || {};
  const pri = data.primary || {}, stb = data.standby || {};
  const haCfg = meta.ha_monitor || {}, pathCfg = meta.paths || {}, secCfg = meta.security || {};
  const failoverVal = haCfg.failover_state_value || "ACTIVE_FAILOVER";
  const isFailover = !isSingle && feat.enable_ha_monitor !== false && ha.state === failoverVal;

  document.title = meta.title || "VPS HA Command Center";
  document.getElementById("hdrTitle").textContent = meta.title || "VPS HA Command Center";
  if (!timerInitialized && meta.ui_default_ms != null) {
    const sel = document.getElementById("refreshSel");
    if ([...sel.options].some(o => Number(o.value) === Number(meta.ui_default_ms))) {
      sel.value = String(meta.ui_default_ms);
      resetTimer();
    }
    timerInitialized = true;
  }

  // Compute health
  const prodApps = (data.apps || []).filter(a => a.group === "prod");
  const allAppsOk = prodApps.length === 0 || prodApps.every(a => a.ok);
  const mariaEnabled = feat.enable_mariadb !== false;
  const pgEnabled = feat.enable_postgres !== false;
  const lsyncdEnabled = !isSingle && feat.enable_lsyncd !== false;
  const resticEnabled = feat.enable_restic !== false;
  const haEnabled = !isSingle && feat.enable_ha_monitor !== false;
  const wgEnabled = feat.enable_wireguard !== false;

  const mariaOk = !mariaEnabled || stb.mariadb?.ok === true;
  const pgOk = !pgEnabled || (stb.postgres?.ok === true && (isSingle || isFailover || stb.postgres?.lag_bytes === 0));
  const lsyncdOk = !lsyncdEnabled || pri.lsyncd?.active !== false;
  const bakOk = !resticEnabled || data.backup_cloud?.today_verified || data.backup_cloud?.log?.log_done_today;
  const priOk = isSingle || pri.reachable === true;
  const probeOk = !haEnabled || h.status === "OK";
  const healthy = !isFailover && priOk && mariaOk && pgOk && lsyncdOk && allAppsOk && probeOk;

  const dot = document.getElementById("hdrDot");
  dot.className = "pulse" + (isFailover ? " bad" : (healthy ? "" : " warn"));
  const overallText = isFailover ? failoverVal.replace(/_/g, " ") : (healthy ? (isSingle ? "SINGLE NODE OK" : "ALL HEALTHY") : "CHECK NEEDED");
  document.getElementById("overallPill").outerHTML = `<span id="overallPill" class="pill ${isFailover ? "bad" : (healthy ? "ok" : "warn")}">${esc(overallText)}</span>`;
  const hostRole = isSingle ? "Single-node" : "Standby-hosted";
  document.getElementById("hdrSub").textContent = `Updated: ${data.generated_at} · Hub: ${stb.hostname || "-"} (${hostRole})`;

  // Panel 1 & 2 layout reflow
  const showRep = mariaEnabled || pgEnabled || lsyncdEnabled;
  setSpan("panelHa", haEnabled, showRep ? "span-7" : "span-12");
  setSpan("panelRep", showRep, haEnabled ? "span-5" : "span-12");

  const wgPeer = ((stb.wireguard || {}).peers || [])[0] || {};
  if (haEnabled) {
    document.getElementById("haStatePill").outerHTML = `<span id="haStatePill" class="pill ${isFailover ? "bad" : "ok"}">${esc(ha.state || "UNKNOWN")}</span>`;
    const timerUnit = haCfg.monitor_timer_unit || "vps-ha-monitor.timer";
    const timerState = stb.services?.[timerUnit] || "unknown";
    let kpiHtml = `
      <div class="kpi"><div class="k">Monitor Timer</div><div class="v">${esc(timerState)}</div></div>
      <div class="kpi"><div class="k">Failcount</div><div class="v mono">${esc(h.fail_count ?? "-")} / ${esc(h.fail_threshold ?? haCfg.fail_threshold ?? 3)}</div></div>
    `;
    if (wgEnabled) {
      kpiHtml += `<div class="kpi"><div class="k">WG Handshake</div><div class="v mono">${wgPeer.handshake_age_sec != null ? esc(wgPeer.handshake_age_sec)+"s ago" : "-"}</div></div>`;
    }
    kpiHtml += `<div class="kpi"><div class="k">Health Status</div><div class="v mono">${esc(h.status || "-")}</div></div>`;
    document.getElementById("haKpis").innerHTML = kpiHtml;

    const p = h.paths || {}, c = h.checks || {};
    const chip = (ok, lbl) => pillHtml(ok === true ? "ok" : (ok === false ? "bad" : "info"), (ok === true ? "✓ " : ok === false ? "✗ " : "○ ") + lbl + (ok === null ? " (idle)" : ""));
    document.getElementById("probeChips").innerHTML =
      chip(h.self_internet_ok, "Hub Internet") +
      chip(p.wireguard_https, "Path 1: Private VPN") +
      chip(p.public_direct_https, "Path 2: Public IP") +
      chip(p.cloudflare_edge_https, "Path 3: Edge CDN") +
      chip(c.primary_host_npm_ok, haCfg.probe_secondary_label || "Host / Proxy") +
      chip(c.primary_app_ok, haCfg.probe_primary_label || "Primary App");
    document.getElementById("probeDetail").textContent = `${h.checked_at || "-"} — ${h.detail || "No multi-path probe data yet."}`;
    document.getElementById("haLogPath").textContent = `${pathCfg.ha_log_file || "/var/log/vps-ha.log"} (last ${pathCfg.ha_log_tail_lines || 25} lines)`;
    document.getElementById("haLogs").innerHTML = (ha.log_tail || []).slice().reverse().map(ln => {
      const cls = /FAIL|GAGAL|ERROR|CRIT/i.test(ln) ? "bad" : (/WARN|ALERT|PERINGATAN/i.test(ln) ? "warn" : (/OK|RECOVER|PULIH|SUKSES/i.test(ln) ? "ok" : ""));
      return `<div class="logline ${cls}">${esc(ln)}</div>`;
    }).join("") || '<div class="muted">Log is empty</div>';
  }

  // Panel 2 cards (only enabled modules)
  if (showRep) {
    const repOk = mariaOk && pgOk && lsyncdOk;
    document.getElementById("repPill").outerHTML = `<span id="repPill" class="pill ${repOk ? "ok" : "warn"}">${repOk ? (isSingle ? "DB HEALTHY" : "IN SYNC") : "ATTENTION"}</span>`;
    let repCards = "";
    if (mariaEnabled) {
      const bm = stb.mariadb || {}, pm = pri.mariadb || {};
      if (isSingle) {
        repCards += `<div class="rep-box">
          <div style="display:flex;justify-content:space-between;margin-bottom:8px"><strong>MariaDB (Primary)</strong>${pillHtml(bm.ok ? "ok" : "bad", bm.ok ? "OK" : "ERR")}</div>
          <div class="rep-row"><span class="muted">Binlog</span><span class="mono">${esc(bm.file||"-")}:${esc(bm.position||"-")}</span></div>
          <div class="rep-row"><span class="muted">Binlog DBs</span><span class="mono">${esc(bm.binlog_do_db||"-")}</span></div>
          ${bm.error ? `<div class="sub" style="color:#fca5a5;margin-top:4px">${esc(bm.error)}</div>` : ""}
        </div>`;
      } else {
        repCards += `<div class="rep-box">
          <div style="display:flex;justify-content:space-between;margin-bottom:8px"><strong>MariaDB (GTID Replica)</strong>${pillHtml(mariaOk ? "ok" : "bad", mariaOk ? "SYNC" : "ERR")}</div>
          <div class="rep-row"><span class="muted">Primary Binlog</span><span class="mono">${esc(pm.file||"-")}:${esc(pm.position||"-")}</span></div>
          <div class="rep-row"><span class="muted">IO / SQL Thread</span><span class="mono">${esc(bm.io_running||"-")} / ${esc(bm.sql_running||"-")}</span></div>
          <div class="rep-row"><span class="muted">Seconds Behind</span><span class="mono">${bm.seconds_behind != null ? esc(bm.seconds_behind)+" s" : "-"}</span></div>
          <div class="rep-row"><span class="muted">GTID / Read Only</span><span class="mono">${esc(bm.gtid_pos||"-")} / ${esc(bm.read_only||"-")}</span></div>
          ${bm.last_error ? `<div class="sub" style="color:#fca5a5;margin-top:4px">${esc(bm.last_error)}</div>` : ""}
        </div>`;
      }
    }
    if (pgEnabled) {
      const bp = stb.postgres || {}, pgPriRep = (pri.postgres?.replicas || [])[0] || {};
      if (isSingle) {
        const repList = bp.replicas || [];
        repCards += `<div class="rep-box">
          <div style="display:flex;justify-content:space-between;margin-bottom:8px"><strong>PostgreSQL (Primary)</strong>${pillHtml(bp.ok ? "ok" : "warn", bp.ok ? "OK" : "CHECK")}</div>
          <div class="rep-row"><span class="muted">Connected Replicas</span><span class="mono">${esc(repList.length)}</span></div>
          ${bp.error ? `<div class="sub" style="color:#fca5a5;margin-top:4px">${esc(bp.error)}</div>` : ""}
        </div>`;
      } else {
        repCards += `<div class="rep-box">
          <div style="display:flex;justify-content:space-between;margin-bottom:8px"><strong>PostgreSQL (Streaming)</strong>${pillHtml(pgOk ? "ok" : "warn", pgOk ? "SYNC" : "CHECK")}</div>
          <div class="rep-row"><span class="muted">Stream State</span><span class="mono">${esc(pgPriRep.state||"-")} (${esc(pgPriRep.sync_state||"-")})</span></div>
          <div class="rep-row"><span class="muted">Standby Mode</span><span class="mono">${bp.in_recovery ? "Hot Standby (RO)" : "Read-Write"}</span></div>
          <div class="rep-row"><span class="muted">Receive / Replay LSN</span><span class="mono">${esc(bp.receive_lsn||"-")} / ${esc(bp.replay_lsn||"-")}</span></div>
          <div class="rep-row"><span class="muted">Byte Lag</span><span class="mono">${bp.lag_bytes != null ? esc(bp.lag_bytes)+" B" : "-"}</span></div>
        </div>`;
      }
    }
    if (lsyncdEnabled) {
      const pMeta = meta.nodes?.primary || {}, sMeta = meta.nodes?.standby || {};
      repCards += `<div class="rep-box">
        <div style="display:flex;justify-content:space-between;margin-bottom:8px"><strong>File Sync (lsyncd)</strong>${pillHtml(pri.lsyncd?.active ? "ok" : "bad", pri.lsyncd?.active ? "ACTIVE" : "STOPPED")}</div>
        <div class="rep-row"><span class="muted">Direction</span><span class="mono">${esc(pMeta.private_ip||"-")} → ${esc(sMeta.private_ip||"-")}</span></div>
        <div class="rep-row"><span class="muted">Fence Flag</span><span class="mono">${pri.fenced ? "FENCED!" : "Clean"}</span></div>
        <div class="sub mono" style="margin-top:6px;max-height:54px;overflow:hidden">${esc((pri.lsyncd?.recent_log || []).slice(-2).join(" | "))}</div>
      </div>`;
    }
    document.getElementById("repGrid").innerHTML = repCards;
  }

  // Panel 3: Server resources
  document.getElementById("srvPanelTitle").textContent = isSingle ? "3. Server Resources (Single Node)" : "3. Server Resources (Side-by-Side)";
  const wgSummary = document.getElementById("wgSummary");
  if (wgEnabled) {
    const iface = stb.wireguard?.interface || "wg0";
    wgSummary.textContent = wgPeer.endpoint ? `${iface} Rx ${fmtBytes(wgPeer.rx_bytes)} · Tx ${fmtBytes(wgPeer.tx_bytes)} · Peer ${wgPeer.endpoint}` : `${iface} status unavailable`;
  } else {
    wgSummary.textContent = "";
  }
  const srvGrid = document.getElementById("serversGrid");
  srvGrid.classList.toggle("dual", !isSingle);
  if (isSingle) {
    srvGrid.innerHTML = renderServer(meta.nodes?.primary || {}, stb, data.history?.standby, feat);
  } else {
    srvGrid.innerHTML =
      renderServer(meta.nodes?.primary || {}, pri, data.history?.primary, feat) +
      renderServer(meta.nodes?.standby || {}, stb, data.history?.standby, feat);
  }

  // Panel 4A & 4B layout reflow
  setSpan("panelApps", true, resticEnabled ? "span-7" : "span-12");
  setSpan("panelBackup", resticEnabled, "span-5");

  const okCount = prodApps.filter(a => a.ok).length;
  document.getElementById("appsPill").outerHTML = `<span id="appsPill" class="pill ${okCount===prodApps.length ? "ok" : "bad"}">${okCount}/${prodApps.length} PROD OK</span>`;
  const sslCrit = secCfg.ssl_crit_days ?? 14, sslWarn = secCfg.ssl_warn_days ?? 30;
  document.getElementById("appsBody").innerHTML = (data.apps || []).map(a => {
    const sslCls = a.ssl_days == null ? "info" : (a.ssl_days < sslCrit ? "bad" : (a.ssl_days < sslWarn ? "warn" : "ok"));
    return `<tr>
      <td>${esc(a.label)}${a.group==="admin" ? ' <span class="muted">(admin)</span>' : ""}</td>
      <td class="mono">${esc(a.domain)}</td>
      <td>${pillHtml(a.ok ? "ok" : "bad", a.http_code || "ERR")}</td>
      <td class="mono">${esc(a.latency_ms)} ms</td>
      <td>${pillHtml(sslCls, a.ssl_days != null ? a.ssl_days+" d" : "n/a")}</td>
    </tr>`;
  }).join("") || '<tr><td colspan="5" class="muted">No domains configured</td></tr>';

  if (resticEnabled) {
    const bc = data.backup_cloud || {}, lg = bc.log || {}, rs = bc.restic || {};
    document.getElementById("bakPill").outerHTML = `<span id="bakPill" class="pill ${bakOk ? "ok" : "warn"}">${bakOk ? "TODAY OK" : "PENDING"}</span>`;
    const tzLabel = meta.timezone_label || "UTC";
    const snapRows = (rs.snapshots || []).map(s => `<tr>
      <td class="mono">${esc(s.id)}</td>
      <td class="mono">${esc(s.time_display)}</td>
      <td>${renderTags(s.tags)}</td>
    </tr>`).join("");
    document.getElementById("bakBox").innerHTML = `
      <div class="kpis" style="grid-template-columns:repeat(2,1fr)">
        <div class="kpi"><div class="k">Today Target</div><div class="v mono" style="font-size:.86rem">${esc(lg.today_tag || "-")}</div></div>
        <div class="kpi"><div class="k">Total Snapshots</div><div class="v mono">${rs.count != null ? esc(rs.count) : "…"}</div></div>
      </div>
      <div class="rep-row"><span class="muted">Primary Schedule</span><span class="mono">${esc(pathCfg.backup_primary_schedule || "02:00")} ${esc(tzLabel)}</span></div>
      ${!isSingle ? `<div class="rep-row"><span class="muted">Fallback Schedule</span><span class="mono">${esc(pathCfg.backup_fallback_schedule || "03:30")} ${esc(tzLabel)}</span></div>` : ""}
      <div class="rep-row"><span class="muted">Last Restic Check</span><span class="mono">${esc(rs.checked_at || "waiting...")}</span></div>
      <div class="sub mono" style="margin:8px 0">${esc(lg.last_done_line || "-")}</div>
      ${pri.backup_fallback_last ? `<div class="sub mono" style="margin:4px 0 8px;color:#7dd3fc">${esc(pri.backup_fallback_last)}</div>` : ""}
      ${rs.ok === false ? `<div class="sub" style="color:#fca5a5">${esc(rs.error)}</div>` : ""}
      <div class="scroll-x" style="margin-top:8px">
        <table><thead><tr><th>ID</th><th>Time (${esc(tzLabel)})</th><th>Tags</th></tr></thead><tbody>${snapRows || '<tr><td colspan="3" class="muted">Loading restic snapshots...</td></tr>'}</tbody></table>
      </div>
    `;
  }
}

let timer = null;
async function load(){
  try{
    const r = await fetch("/api/status", {cache:"no-store"});
    if (r.status === 401) { location.reload(); return; }
    const data = await r.json();
    render(data);
  }catch(e){
    document.getElementById("hdrSub").textContent = "Failed loading /api/status: " + e.message;
  }
}
function resetTimer(){
  if (timer) clearInterval(timer);
  const ms = Number(document.getElementById("refreshSel").value);
  if (ms > 0) timer = setInterval(load, ms);
}
document.getElementById("refreshSel").addEventListener("change", resetTimer);
document.getElementById("btnRefresh").addEventListener("click", load);
load();
resetTimer();
</script>
</body>
</html>
"""


def build_status_payload(cfg, state, lock):
    features = cfg.get("features", {})
    paths = cfg.get("paths", {})
    ha_mon = cfg.get("ha_monitor", {})
    is_single = cfg.get("mode") == "single_node"

    ha_data = {"enabled": False, "state": "SINGLE_NODE" if is_single else "DISABLED", "health": {}, "log_tail": []}
    if not is_single and features.get("enable_ha_monitor", True):
        ha_data = {
            "enabled": True,
            "state": read_text_file(paths.get("ha_state_file", "/var/lib/vps-ha/state"), ha_mon.get("default_state_value", "STANDBY")),
            "health": read_json_file(paths.get("ha_health_file", "/run/vps-ha-health.json")) or {},
            "log_tail": tail_file(paths.get("ha_log_file", "/var/log/vps-ha.log"), int(paths.get("ha_log_tail_lines", 25))),
        }

    bak_cloud = {"enabled": False}
    if features.get("enable_restic", True):
        bak_log = parse_backup_log(cfg)
        with lock:
            rs = dict(state["restic"])
        bak_cloud = {
            "enabled": True,
            "today_verified": bool(rs.get("today_verified")),
            "restic": rs,
            "log": bak_log,
        }

    with lock:
        return {
            "generated_at": format_now(cfg),
            "meta": build_ui_meta(cfg),
            "ha": ha_data,
            "standby": state["standby"],
            "primary": state["primary"],
            "apps": list(state["apps"]),
            "backup_cloud": bak_cloud,
            "history": {
                "primary": {"cpu": list(state["hist_pri_cpu"]), "ram": list(state["hist_pri_ram"])},
                "standby": {"cpu": list(state["hist_stb_cpu"]), "ram": list(state["hist_stb_ram"])},
            },
        }


def make_handler(cfg, dash_user, dash_hash, state, lock, rate_limiter=None, html_bytes=None):
    sec = cfg.get("security", {})
    trusted_nets = compile_trusted_proxies(sec.get("trusted_proxy_cidrs"))
    limiter = rate_limiter or RateLimiter(
        max_fails=int(sec.get("rate_limit_max_fails", 15)),
        window_sec=int(sec.get("rate_limit_window_sec", 300)),
    )
    html_data = html_bytes if html_bytes is not None else DASHBOARD_HTML.encode("utf-8")
    healthz_enabled = bool(cfg.get("healthz_enabled", True))
    healthz_public = bool(cfg.get("healthz_public", False))

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _client_ip(self):
            return resolve_client_ip(self.client_address[0], self.headers, trusted_nets)

        def _send(self, code, body, ctype, extra_headers=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _check_auth(self):
            ip = self._client_ip()
            if limiter.is_limited(ip):
                self._send(429, b'{"error":"too_many_attempts"}', "application/json; charset=utf-8")
                return False

            hdr = self.headers.get("Authorization", "")
            ok = False
            if hdr.startswith("Basic "):
                try:
                    raw = base64.b64decode(hdr[6:].strip()).decode("utf-8")
                    if ":" in raw:
                        u, pw = raw.split(":", 1)
                        if hmac.compare_digest(u, dash_user) and verify_pbkdf2(pw, dash_hash):
                            ok = True
                except Exception:
                    ok = False
            if ok:
                limiter.reset(ip)
                return True

            limiter.record_failure(ip)
            self._send(
                401,
                b'{"error":"auth_required"}',
                "application/json; charset=utf-8",
                {"WWW-Authenticate": 'Basic realm="VPS HA Monitor"'},
            )
            return False

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/healthz" and healthz_enabled:
                if not healthz_public and not self._check_auth():
                    return
                return self._send(200, b'{"status":"ok"}', "application/json; charset=utf-8")
            if not self._check_auth():
                return
            if path in ("/", "/index.html"):
                return self._send(200, html_data, "text/html; charset=utf-8")
            if path == "/api/status":
                payload = build_status_payload(cfg, state, lock)
                return self._send(200, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8")
            return self._send(404, b'{"error":"not_found"}', "application/json; charset=utf-8")

        def do_POST(self):
            return self._send(405, b'{"error":"method_not_allowed"}', "application/json; charset=utf-8")

    return Handler


def main(argv=None):
    parser = argparse.ArgumentParser(description="Universal VPS HA Monitoring Dashboard Hub")
    parser.add_argument("--env", default=os.environ.get("MONITOR_ENV", DEFAULT_ENV_PATH), help="Path to monitor.env")
    parser.add_argument("--config", default=None, help="Path to dashboard.json")
    parser.add_argument("--check-config", action="store_true", help="Validate dashboard config and exit")
    parser.add_argument("--hash-password", action="store_true", help="Generate PBKDF2-SHA256 hash interactively and exit")
    parser.add_argument("--password-stdin", action="store_true", help="With --hash-password, read password from stdin")
    args = parser.parse_args(argv)

    if args.hash_password:
        if args.password_stdin:
            pw = sys.stdin.readline().rstrip("\r\n")
        else:
            pw = getpass.getpass("Dashboard password: ")
            confirm = getpass.getpass("Confirm password: ")
            if pw != confirm:
                raise SystemExit("Passwords do not match")
        print(hash_password(pw))
        return 0

    if args.check_config:
        cfg_path = args.config or DEFAULT_CONFIG_PATH
        load_config(cfg_path)
        print(f"OK: dashboard config valid ({cfg_path})")
        return 0

    env_cfg = load_env(args.env)
    cfg_path = args.config or env_cfg.get("DASH_CONFIG") or DEFAULT_CONFIG_PATH
    cfg = load_config(cfg_path)

    os.environ["TZ"] = cfg.get("timezone", "UTC")
    if hasattr(time, "tzset"):
        time.tzset()

    is_single = cfg.get("mode") == "single_node"
    token = env_cfg.get("MONITOR_TOKEN", "").strip()
    dash_user = env_cfg.get("DASH_USER", "admin").strip()
    dash_hash = env_cfg.get("DASH_PASS_HASH", "").strip()
    primary_url = (
        env_cfg.get("PRIMARY_AGENT_URL", "").strip()
        or cfg.get("nodes", {}).get("primary", {}).get("agent_url", "").strip()
    )
    bind_addrs = [x.strip() for x in env_cfg.get("DASH_BIND_ADDRS", "127.0.0.1").split(",") if x.strip()]
    port = int(env_cfg.get("DASH_PORT", "9100"))
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid DASH_PORT: {port}")

    if not dash_hash or "REPLACE_" in dash_hash.upper():
        raise SystemExit("DASH_PASS_HASH missing or still placeholder in monitor.env")
    if not is_single and (len(token) < 24 or "REPLACE_WITH" in token.upper()):
        raise SystemExit("MONITOR_TOKEN missing, placeholder, or too short (<24 chars) for active_passive mode")

    refresh_cfg = cfg.get("refresh", {})
    metrics_sec = max(2, int(refresh_cfg.get("metrics_interval_sec", 10)))
    apps_sec = max(10, int(refresh_cfg.get("apps_interval_sec", 60)))
    restic_sec = max(60, int(refresh_cfg.get("restic_interval_sec", 1800)))
    hist_len = max(10, int(refresh_cfg.get("history_points", 60)))
    req_timeout = int(cfg.get("security", {}).get("request_timeout_sec", 6))
    agent_timeout = int(cfg.get("security", {}).get("agent_timeout_sec", 4))
    features = cfg.get("features", {})

    cpu = CpuTracker()
    time.sleep(0.3)
    lock = threading.Lock()
    initial_primary = {"reachable": False, "error": "single_node mode"} if is_single else fetch_primary(primary_url, token, timeout=agent_timeout)
    state = {
        "standby": collect_local(cpu, cfg),
        "primary": initial_primary,
        "apps": [],
        "restic": {"ok": None, "checked_at": "loading..."},
        "hist_pri_cpu": collections.deque(maxlen=hist_len),
        "hist_pri_ram": collections.deque(maxlen=hist_len),
        "hist_stb_cpu": collections.deque(maxlen=hist_len),
        "hist_stb_ram": collections.deque(maxlen=hist_len),
    }

    def push_hist():
        b = state["standby"]
        state["hist_stb_cpu"].append(b.get("cpu_pct", 0))
        state["hist_stb_ram"].append(b.get("memory", {}).get("mem_pct", 0))
        p = state["primary"]
        if not is_single and p.get("reachable"):
            state["hist_pri_cpu"].append(p.get("cpu_pct", 0))
            state["hist_pri_ram"].append(p.get("memory", {}).get("mem_pct", 0))

    push_hist()

    def metrics_loop():
        while True:
            time.sleep(metrics_sec)
            try:
                b = collect_local(cpu, cfg)
                p = {"reachable": False, "error": "single_node mode"} if is_single else fetch_primary(primary_url, token, timeout=agent_timeout)
                with lock:
                    state["standby"] = b
                    state["primary"] = p
                    push_hist()
            except Exception as exc:
                print(f"metrics loop err: {exc}", flush=True)

    def apps_loop():
        domains = cfg.get("domains", [])
        while True:
            res = []
            for d in domains:
                res.append(check_domain(d["label"], d["domain"], d.get("path", "/"), d.get("group", "prod"), timeout=req_timeout))
            with lock:
                state["apps"] = res
            time.sleep(apps_sec)

    def restic_loop():
        while True:
            rs = query_restic(cfg)
            with lock:
                state["restic"] = rs
            time.sleep(restic_sec)

    threading.Thread(target=metrics_loop, daemon=True).start()
    if cfg.get("domains"):
        threading.Thread(target=apps_loop, daemon=True).start()
    if features.get("enable_restic", True):
        threading.Thread(target=restic_loop, daemon=True).start()

    handler = make_handler(cfg, dash_user, dash_hash, state, lock)
    servers = []
    for addr in bind_addrs:
        try:
            s = ThreadingHTTPServer((addr, port), handler)
            servers.append(s)
            print(f"vps-ha-dashboard listening on {addr}:{port}", flush=True)
        except Exception as exc:
            print(f"WARN: failed binding {addr}:{port}: {exc}", flush=True)
    if not servers:
        raise SystemExit("No bind addresses succeeded")

    for s in servers[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    servers[0].serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
