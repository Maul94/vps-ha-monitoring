"""Comprehensive stdlib unittest suite for vps-ha-monitor."""
import base64
import collections
import importlib.util
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_module(name, rel_path):
    full_path = os.path.join(REPO_ROOT, rel_path)
    spec = importlib.util.spec_from_file_location(name, full_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


agent_mod = load_module("vps_ha_agent", os.path.join("agent", "vps-ha-agent.py"))
dash_mod = load_module("vps_ha_dashboard", os.path.join("dashboard", "vps-ha-dashboard.py"))


class DummyCpu:
    def pct(self):
        return 12.5


class TestConfigValidation(unittest.TestCase):
    def test_example_config_is_valid(self):
        path = os.path.join(REPO_ROOT, "config", "dashboard.example.json")
        cfg = dash_mod.load_config(path)
        self.assertEqual(cfg["mode"], "active_passive")
        self.assertTrue(cfg["features"]["enable_ha_monitor"])
        self.assertTrue(cfg["features"]["enable_restic"])
        self.assertGreater(len(cfg["domains"]), 0)

    def test_single_node_without_agent_url_is_valid(self):
        cfg = dash_mod.deep_merge(
            dash_mod.DEFAULT_CONFIG,
            {"mode": "single_node", "nodes": {"primary": {"agent_url": ""}}},
        )
        self.assertEqual(dash_mod.validate_config(cfg), [])

    def test_invalid_mode_rejected(self):
        cfg = dash_mod.deep_merge(dash_mod.DEFAULT_CONFIG, {"mode": "cluster_magic"})
        errs = dash_mod.validate_config(cfg)
        self.assertTrue(any("mode" in e for e in errs))

    def test_invalid_feature_type_rejected(self):
        cfg = dash_mod.deep_merge(dash_mod.DEFAULT_CONFIG, {"features": {"enable_mariadb": "yes"}})
        errs = dash_mod.validate_config(cfg)
        self.assertTrue(any("enable_mariadb" in e for e in errs))

    def test_invalid_domain_and_cidr_rejected(self):
        cfg = dash_mod.deep_merge(
            dash_mod.DEFAULT_CONFIG,
            {
                "domains": [{"label": "Bad", "domain": "bad/domain", "path": "no-slash", "group": "other"}],
                "security": {"trusted_proxy_cidrs": ["not-a-cidr"]},
            },
        )
        errs = dash_mod.validate_config(cfg)
        self.assertTrue(any("domain" in e for e in errs))
        self.assertTrue(any("path" in e for e in errs))
        self.assertTrue(any("group" in e for e in errs))
        self.assertTrue(any("CIDR" in e for e in errs))

    def test_env_loader_quotes_and_comments(self):
        with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as f:
            f.write("# comment line\n")
            f.write("FOO=bar\n")
            f.write("QUOTED='hello world'\n")
            f.write('DQUOTED="a=b=c"\n')
            path = f.name
        try:
            env = dash_mod.load_env(path)
            self.assertEqual(env["FOO"], "bar")
            self.assertEqual(env["QUOTED"], "hello world")
            self.assertEqual(env["DQUOTED"], "a=b=c")
        finally:
            os.unlink(path)


class TestSecurityPrimitives(unittest.TestCase):
    def test_pbkdf2_hash_and_verify(self):
        hashed = dash_mod.hash_password("S3cure!Passw0rd", iterations=20000)
        self.assertTrue(hashed.startswith("pbkdf2_sha256$20000$"))
        self.assertTrue(dash_mod.verify_pbkdf2("S3cure!Passw0rd", hashed))
        self.assertFalse(dash_mod.verify_pbkdf2("wrong", hashed))
        self.assertFalse(dash_mod.verify_pbkdf2("S3cure!Passw0rd", "sha256$100$aa$bb"))
        self.assertFalse(dash_mod.verify_pbkdf2("S3cure!Passw0rd", "pbkdf2_sha256$500$aa$bb"))
        self.assertFalse(dash_mod.verify_pbkdf2("S3cure!Passw0rd", "malformed"))

    def test_rate_limiter_sliding_window_and_reset(self):
        rl = dash_mod.RateLimiter(max_fails=3, window_sec=60, max_keys=2)
        self.assertFalse(rl.is_limited("198.51.100.1", now=100))
        rl.record_failure("198.51.100.1", now=100)
        rl.record_failure("198.51.100.1", now=110)
        rl.record_failure("198.51.100.1", now=120)
        self.assertTrue(rl.is_limited("198.51.100.1", now=125))
        # Outside window -> allowed again
        self.assertFalse(rl.is_limited("198.51.100.1", now=200))
        # Reset clears history
        rl.record_failure("198.51.100.2", now=200)
        rl.record_failure("198.51.100.2", now=201)
        rl.record_failure("198.51.100.2", now=202)
        self.assertTrue(rl.is_limited("198.51.100.2", now=203))
        rl.reset("198.51.100.2")
        self.assertFalse(rl.is_limited("198.51.100.2", now=203))
        # Bounded eviction check
        rl.record_failure("198.51.100.3", now=210)
        rl.record_failure("198.51.100.4", now=220)
        rl.record_failure("198.51.100.5", now=230)
        self.assertLessEqual(len(rl._fails), 2)

    def test_resolve_client_ip_only_trusts_configured_proxies(self):
        trusted = dash_mod.compile_trusted_proxies(["127.0.0.1/32", "172.16.0.0/12"])
        hdrs = {"CF-Connecting-IP": "198.51.100.99", "X-Forwarded-For": "198.51.100.88"}
        # Trusted proxy -> honors CF-Connecting-IP
        self.assertEqual(dash_mod.resolve_client_ip("127.0.0.1", hdrs, trusted), "198.51.100.99")
        # IPv4-mapped IPv6 trusted proxy -> honors header
        self.assertEqual(dash_mod.resolve_client_ip("::ffff:127.0.0.1", hdrs, trusted), "198.51.100.99")
        # Untrusted direct client -> ignores spoofed headers
        self.assertEqual(dash_mod.resolve_client_ip("203.0.113.55", hdrs, trusted), "203.0.113.55")
        # XFF fallback selects right-most untrusted IP
        self.assertEqual(
            dash_mod.resolve_client_ip("172.18.0.5", {"X-Forwarded-For": "198.51.100.1, 198.51.100.2, 172.18.0.1"}, trusted),
            "198.51.100.2",
        )

    def test_agent_bind_validation(self):
        # Private/VPN/loopback allowed
        self.assertEqual(agent_mod.validate_bind_address("10.99.0.1"), "10.99.0.1")
        self.assertEqual(agent_mod.validate_bind_address("127.0.0.1"), "127.0.0.1")
        self.assertEqual(agent_mod.validate_bind_address("192.168.1.10"), "192.168.1.10")
        self.assertEqual(agent_mod.validate_bind_address("100.64.0.5"), "100.64.0.5")
        self.assertEqual(agent_mod.validate_bind_address("fd00::1"), "fd00::1")
        # Wildcard & public rejected by default
        for bad in ("0.0.0.0", "::", "203.0.113.10", "8.8.8.8", "", "not-an-ip"):
            with self.assertRaises(ValueError):
                agent_mod.validate_bind_address(bad, allow_public_bind=False)
        # Explicit override allows wildcard & public IP
        self.assertEqual(agent_mod.validate_bind_address("0.0.0.0", allow_public_bind=True), "0.0.0.0")
        self.assertEqual(agent_mod.validate_bind_address("203.0.113.10", allow_public_bind=True), "203.0.113.10")

    def test_agent_token_validation(self):
        with self.assertRaises(ValueError):
            agent_mod.validate_token("short")
        with self.assertRaises(ValueError):
            agent_mod.validate_token("REPLACE_WITH_LONG_PLACEHOLDER_TOKEN_123456")
        valid = "a" * 32
        self.assertEqual(agent_mod.validate_token(valid), valid)

    def test_parse_mem_to_mib(self):
        self.assertEqual(agent_mod.parse_mem_to_mib("128MiB"), 128.0)
        self.assertEqual(agent_mod.parse_mem_to_mib("1.5GiB"), 1536.0)
        self.assertEqual(dash_mod.parse_mem_to_mib("512KiB"), 0.5)
        self.assertIsNone(dash_mod.parse_mem_to_mib("unknown"))


class TestMockedCollectors(unittest.TestCase):
    def test_agent_feature_toggles_disabled(self):
        cfg = agent_mod.deep_merge(
            agent_mod.DEFAULT_AGENT_CONFIG,
            {
                "features": {
                    "enable_mariadb": False,
                    "enable_postgres": False,
                    "enable_lsyncd": False,
                    "enable_docker": False,
                    "enable_restic": False,
                    "enable_wireguard": False,
                },
                "nodes": {"primary": {"services": []}},
            },
        )
        fake_mem = {
            "mem_total_mib": 1024.0, "mem_used_mib": 256.0, "mem_avail_mib": 768.0,
            "mem_pct": 25.0, "swap_total_mib": 512.0, "swap_used_mib": 0.0, "swap_pct": 0.0,
        }
        with mock.patch.object(agent_mod, "read_mem_swap", return_value=fake_mem), \
             mock.patch.object(agent_mod, "read_uptime", return_value=1234), \
             mock.patch.object(agent_mod, "read_mariadb_primary") as m_maria, \
             mock.patch.object(agent_mod, "read_pg_primary") as m_pg, \
             mock.patch.object(agent_mod, "read_docker") as m_docker, \
             mock.patch.object(agent_mod, "read_wg") as m_wg:
            snap = agent_mod.collect_snapshot(DummyCpu(), cfg)
            m_maria.assert_not_called()
            m_pg.assert_not_called()
            m_docker.assert_not_called()
            m_wg.assert_not_called()
            self.assertIsNone(snap["mariadb"])
            self.assertIsNone(snap["postgres"])
            self.assertIsNone(snap["lsyncd"])
            self.assertIsNone(snap["wireguard"])
            self.assertEqual(snap["containers"], [])
            self.assertEqual(snap["backup_fallback_last"], "")

    def test_agent_feature_toggles_enabled(self):
        cfg = agent_mod.deep_merge(
            agent_mod.DEFAULT_AGENT_CONFIG,
            {"nodes": {"primary": {"services": ["lsyncd"]}}},
        )
        fake_mem = {
            "mem_total_mib": 2048.0, "mem_used_mib": 512.0, "mem_avail_mib": 1536.0,
            "mem_pct": 25.0, "swap_total_mib": 0.0, "swap_used_mib": 0.0, "swap_pct": 0.0,
        }
        with mock.patch.object(agent_mod, "read_mem_swap", return_value=fake_mem), \
             mock.patch.object(agent_mod, "read_uptime", return_value=5000), \
             mock.patch.object(agent_mod, "read_services", return_value={"lsyncd": "active"}), \
             mock.patch.object(agent_mod, "read_mariadb_primary", return_value={"ok": True, "file": "bin.001", "position": "123"}), \
             mock.patch.object(agent_mod, "read_pg_primary", return_value={"ok": True, "replicas": []}), \
             mock.patch.object(agent_mod, "read_docker", return_value=[{"name": "app", "state": "running"}]), \
             mock.patch.object(agent_mod, "read_wg", return_value={"up": True, "interface": "wg0", "peers": []}), \
             mock.patch.object(agent_mod, "tail_file", return_value=["line vps-backup-fallback ok"]):
            snap = agent_mod.collect_snapshot(DummyCpu(), cfg)
            self.assertTrue(snap["mariadb"]["ok"])
            self.assertTrue(snap["postgres"]["ok"])
            self.assertTrue(snap["lsyncd"]["active"])
            self.assertTrue(snap["wireguard"]["up"])
            self.assertEqual(len(snap["containers"]), 1)
            self.assertIn("vps-backup-fallback", snap["backup_fallback_last"])

    def test_restic_preserves_all_tags_including_manual_and_note(self):
        fake_snaps = [
            {
                "short_id": "abc12345",
                "time": "2026-12-20T02:00:00Z",
                "hostname": "standby-1",
                "tags": ["daily-auto", "daily-2026-12-20", "manual", "note-before-upgrade"],
                "paths": ["/srv/apps", "/var/backups"],
            }
        ]
        cfg = dash_mod.deep_merge(dash_mod.DEFAULT_CONFIG, {"paths": {"restic_no_cache": True}})
        with mock.patch.object(dash_mod, "run_cmd", return_value=(0, json.dumps(fake_snaps))) as m_cmd:
            res = dash_mod.query_restic(cfg)
            self.assertTrue(res["ok"])
            self.assertEqual(res["count"], 1)
            self.assertEqual(
                res["snapshots"][0]["tags"],
                ["daily-auto", "daily-2026-12-20", "manual", "note-before-upgrade"],
            )
            self.assertIn("--no-cache", m_cmd.call_args[0][0])

    def test_dashboard_mariadb_and_pg_parsers(self):
        maria_out = (
            "*** 1. row ***\n"
            "Slave_IO_Running: Yes\n"
            "Slave_SQL_Running: Yes\n"
            "Seconds_Behind_Master: 0\n"
            "Using_Gtid: Slave_Pos\n"
            "Gtid_IO_Pos: 0-1-42\n"
            "Last_Error: \n"
            "read_only\tON\n"
        )
        with mock.patch.object(dash_mod, "run_cmd", return_value=(0, maria_out)):
            m = dash_mod.read_mariadb_replica()
            self.assertTrue(m["ok"])
            self.assertEqual(m["seconds_behind"], 0)
            self.assertEqual(m["read_only"], "ON")

        pg_out = "t|0/5000000|0/5000000|0|12"
        with mock.patch.object(dash_mod, "run_cmd", return_value=(0, pg_out)) as m_cmd:
            p = dash_mod.read_pg_replica({"postgres_mode": "local", "postgres_user": "pgmon", "postgres_command": "psql"})
            self.assertTrue(p["ok"])
            self.assertTrue(p["in_recovery"])
            self.assertEqual(p["lag_bytes"], 0)
            self.assertEqual(m_cmd.call_args[0][0][0], "psql")


class TestHTTPServers(unittest.TestCase):
    def _req(self, url, headers=None, method="GET"):
        req = urllib.request.Request(url, headers=headers or {}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    def test_agent_http_auth_and_read_only(self):
        token = "test-bearer-token-1234567890abcdef"
        cache = {"data": {"role": "primary", "cpu_pct": 11.2}}
        lock = threading.Lock()
        cfg = agent_mod.deep_merge(agent_mod.DEFAULT_AGENT_CONFIG, {"healthz_public": True})
        handler = agent_mod.make_handler(token, cache, lock, cfg)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # Public /healthz returns minimal ok payload
            code, hdrs, body = self._req(f"http://127.0.0.1:{port}/healthz")
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body), {"status": "ok"})
            self.assertEqual(hdrs.get("Cache-Control"), "no-store")
            self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")

            # Missing/wrong token -> 401
            code, _, _ = self._req(f"http://127.0.0.1:{port}/metrics")
            self.assertEqual(code, 401)
            code, _, _ = self._req(f"http://127.0.0.1:{port}/metrics", {"Authorization": "Bearer wrong"})
            self.assertEqual(code, 401)

            # Valid token -> 200 metrics
            code, _, body = self._req(f"http://127.0.0.1:{port}/metrics", {"Authorization": f"Bearer {token}"})
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body)["cpu_pct"], 11.2)

            # Unknown path -> 404
            code, _, _ = self._req(f"http://127.0.0.1:{port}/nope", {"Authorization": f"Bearer {token}"})
            self.assertEqual(code, 404)

            # Write methods -> 405
            code, _, _ = self._req(f"http://127.0.0.1:{port}/metrics", {"Authorization": f"Bearer {token}"}, method="POST")
            self.assertEqual(code, 405)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_dashboard_http_auth_headers_ratelimit_and_healthz(self):
        pw = "CorrectHorseBattery"
        pw_hash = dash_mod.hash_password(pw, iterations=15000)
        cfg = dash_mod.deep_merge(
            dash_mod.DEFAULT_CONFIG,
            {
                "title": "Test HA Monitor",
                "healthz_enabled": True,
                "healthz_public": True,
                "features": {"enable_ha_monitor": False, "enable_restic": False},
                "security": {"rate_limit_max_fails": 2, "rate_limit_window_sec": 60},
            },
        )
        state = {
            "standby": {"hostname": "stb-test", "cpu_pct": 5.0, "memory": {"mem_pct": 30.0}},
            "primary": {"reachable": True, "hostname": "pri-test", "cpu_pct": 12.0, "memory": {"mem_pct": 40.0}},
            "apps": [{"label": "App", "domain": "app.example.com", "group": "prod", "ok": True, "http_code": 200, "latency_ms": 25, "ssl_days": 60}],
            "restic": {"ok": True, "snapshots": []},
            "hist_pri_cpu": collections.deque([10.0, 12.0], maxlen=10),
            "hist_pri_ram": collections.deque([38.0, 40.0], maxlen=10),
            "hist_stb_cpu": collections.deque([4.0, 5.0], maxlen=10),
            "hist_stb_ram": collections.deque([28.0, 30.0], maxlen=10),
        }
        lock = threading.Lock()
        limiter = dash_mod.RateLimiter(max_fails=2, window_sec=60)
        handler = dash_mod.make_handler(cfg, "admin", pw_hash, state, lock, rate_limiter=limiter)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            good_auth = "Basic " + base64.b64encode(f"admin:{pw}".encode()).decode()
            bad_auth = "Basic " + base64.b64encode(b"admin:wrong").decode()

            # Public healthz contains zero sensitive info
            code, hdrs, body = self._req(f"http://127.0.0.1:{port}/healthz")
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body), {"status": "ok"})
            self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
            self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(hdrs.get("Referrer-Policy"), "no-referrer")
            self.assertEqual(hdrs.get("Cache-Control"), "no-store")
            self.assertIn("default-src 'self'", hdrs.get("Content-Security-Policy", ""))

            # Authenticated HTML dashboard & API status
            code, hdrs, body = self._req(f"http://127.0.0.1:{port}/", {"Authorization": good_auth})
            self.assertEqual(code, 200)
            self.assertIn(b"VPS HA Command Center", body)
            self.assertIn("text/html", hdrs.get("Content-Type", ""))

            code, _, body = self._req(f"http://127.0.0.1:{port}/api/status", {"Authorization": good_auth})
            self.assertEqual(code, 200)
            payload = json.loads(body)
            self.assertEqual(payload["meta"]["title"], "Test HA Monitor")
            self.assertFalse(payload["ha"]["enabled"])
            self.assertFalse(payload["backup_cloud"]["enabled"])
            self.assertEqual(payload["apps"][0]["domain"], "app.example.com")

            # Brute-force triggers 401 then 429 on 3rd attempt
            code, hdrs, _ = self._req(f"http://127.0.0.1:{port}/api/status", {"Authorization": bad_auth})
            self.assertEqual(code, 401)
            self.assertIn("Basic realm=", hdrs.get("WWW-Authenticate", ""))
            code, _, _ = self._req(f"http://127.0.0.1:{port}/api/status", {"Authorization": bad_auth})
            self.assertEqual(code, 401)
            code, _, _ = self._req(f"http://127.0.0.1:{port}/api/status", {"Authorization": bad_auth})
            self.assertEqual(code, 429)

            # Separate client IP via trusted proxy is not blocked
            code, _, _ = self._req(
                f"http://127.0.0.1:{port}/healthz",
                {"CF-Connecting-IP": "198.51.100.77", "Authorization": good_auth},
            )
            self.assertEqual(code, 200)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_dashboard_healthz_private_by_default(self):
        pw_hash = dash_mod.hash_password("OnlyAuthAllowed", iterations=15000)
        cfg = dash_mod.deep_merge(dash_mod.DEFAULT_CONFIG, {"healthz_enabled": True, "healthz_public": False})
        state = {
            "standby": {}, "primary": {}, "apps": [], "restic": {},
            "hist_pri_cpu": collections.deque(), "hist_pri_ram": collections.deque(),
            "hist_stb_cpu": collections.deque(), "hist_stb_ram": collections.deque(),
        }
        handler = dash_mod.make_handler(cfg, "admin", pw_hash, state, threading.Lock())
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            code, _, _ = self._req(f"http://127.0.0.1:{port}/healthz")
            self.assertEqual(code, 401)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
