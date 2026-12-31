#!/usr/bin/env python3
#
# panel.py - Oracle server panel (monitoring + Compose deploy layer)
# Version: 2.5.1 (2026-12-31)
#
# Purpose:
#   A small, dependency-free web panel for a single Docker host. It shows
#   host metrics, containers, and Compose projects discovered under ~/srv,
#   and can start/stop/restart containers and redeploy Compose projects.
#
# Design principles:
#   - Compose files under ~/srv stay the source of truth. A panel redeploy
#     runs exactly `docker compose pull && docker compose up -d` in the
#     project directory, identical to doing it manually over SSH.
#   - Manual CLI deploys keep working whether or not this panel is running.
#   - Python 3 standard library only. No pip installs, no build step.
#   - Binds to 127.0.0.1 by default. Set PANEL_BIND to your Tailscale/VPN
#     address for remote access. Never bind to 0.0.0.0: controlling Docker
#     is root-equivalent on the host.
#   - Background sampler threads keep an in-memory cache (host 2s,
#     containers 5s, projects 15s, storage 60s) so API responses and view
#     switching never block on Docker.
#
# Configuration (environment variables, normally from /etc/oracle-panel.env):
#   PANEL_BIND            Bind address        (default: 127.0.0.1; set to
#                                             your Tailscale/VPN IP)
#   PANEL_PORT            Bind port           (default: 8080)
#   PANEL_PASSWORD_HASH   PBKDF2 password hash (required)
#   PANEL_SESSION_SECRET  Session signing secret (required)
#   PANEL_SRV_DIR         Projects root       (default: ~/srv)
#   PANEL_AUDIT_LOG       Audit log path      (default: ~/srv/panel-data/audit.log,
#                                             outside the git checkout)
#   PANEL_DOCKER_SOCK     Docker socket       (default: /var/run/docker.sock)
#   PANEL_MONITORS_DB     API monitors SQLite (default: ~/srv/panel-data/monitors.db)
#   PANEL_PUBLIC_BIND     Optional public status listener bind (default: 127.0.0.1)
#   PANEL_PUBLIC_PORT     Optional public-only status port (default: 0 = disabled)
#
# Usage:
#   panel.py                  Run the panel server.
#   panel.py hash-password    Read a password from stdin, print its hash.
#   panel.py --help           Show this help.

import base64
import gzip
import hashlib
import hmac
import http.client
import json
import os
import platform
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlparse

VERSION = "2.5.1"

BIND = os.environ.get("PANEL_BIND", "127.0.0.1")
PORT = int(os.environ.get("PANEL_PORT", "8080"))
PASSWORD_HASH = os.environ.get("PANEL_PASSWORD_HASH", "")
SESSION_SECRET = os.environ.get("PANEL_SESSION_SECRET", "")
SRV_DIR = Path(os.environ.get("PANEL_SRV_DIR", str(Path.home() / "srv"))).expanduser()
AUDIT_LOG = Path(
    os.environ.get("PANEL_AUDIT_LOG", str(SRV_DIR / "panel-data" / "audit.log"))
).expanduser()
DOCKER_SOCK = os.environ.get("PANEL_DOCKER_SOCK", "/var/run/docker.sock")
MONITORS_DB = Path(
    os.environ.get("PANEL_MONITORS_DB", str(AUDIT_LOG.parent / "monitors.db"))
).expanduser()
PUBLIC_BIND = os.environ.get("PANEL_PUBLIC_BIND", "127.0.0.1")
PUBLIC_PORT = int(os.environ.get("PANEL_PUBLIC_PORT", "0") or "0")

SESSION_COOKIE = "panel_session"
SESSION_TTL_SECONDS = 12 * 60 * 60
LOGIN_MAX_FAILURES = 5
LOGIN_LOCKOUT_SECONDS = 300
SAMPLE_INTERVAL_SECONDS = 2
HISTORY_SAMPLES = 1800  # 1 hour at 2s intervals
CONTAINER_HISTORY_SAMPLES = 720  # 1 hour at 5s intervals
STORAGE_HISTORY_SAMPLES = 1440  # 24 hours at 60s intervals
HISTORY_RANGES = {"5m": 300, "15m": 900, "1h": 3600}
COMPOSE_FILENAMES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
CONTAINER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
PROJECT_PATH_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*){0,2}$")
GIT_SCP_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:[A-Za-z0-9._/@-]+$")
GIT_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,119}$")
RESERVED_PROJECT_DIRS = ("panel", "panel-data")
MAX_COMPOSE_BYTES = 256 * 1024
MONITOR_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
MONITOR_ID_RE = re.compile(r"^[a-f0-9]{12}$")
MONITOR_MIN_INTERVAL = 15
MONITOR_MAX_INTERVAL = 3600
MONITOR_MIN_TIMEOUT = 1
MONITOR_MAX_TIMEOUT = 60
MONITOR_MAX_BODY_BYTES = 16 * 1024
MONITOR_MAX_RESPONSE_READ = 64 * 1024
MONITOR_MAX_HEADERS = 20
MONITOR_RAW_RETENTION_DAYS = 30
MONITOR_HOURLY_RETENTION_DAYS = 365
MONITOR_MAX_WINDOW_DAYS = 90


def log(message):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S %Z')}] {message}", flush=True)


# ---------------------------------------------------------------------------
# Password hashing and sessions
# ---------------------------------------------------------------------------

def hash_password(password, iterations=600_000):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations,
        base64.b64encode(salt).decode(),
        base64.b64encode(digest).decode(),
    )


def verify_password(password, stored):
    try:
        scheme, iterations, salt_b64, digest_b64 = stored.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), salt, int(iterations)
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def _sign(value):
    return hmac.new(
        SESSION_SECRET.encode(), value.encode(), hashlib.sha256
    ).hexdigest()


def make_session():
    expiry = str(int(time.time()) + SESSION_TTL_SECONDS)
    nonce = secrets.token_hex(16)
    payload = f"{expiry}.{nonce}"
    return f"{payload}.{_sign(payload)}"


def valid_session(cookie_value):
    if not cookie_value:
        return False
    parts = cookie_value.split(".")
    if len(parts) != 3:
        return False
    expiry, nonce, signature = parts
    if not hmac.compare_digest(signature, _sign(f"{expiry}.{nonce}")):
        return False
    try:
        return int(expiry) > int(time.time())
    except ValueError:
        return False


def csrf_token(session_value):
    return _sign(f"csrf:{session_value}")


# Login rate limiting: {ip: (failure_count, locked_until_epoch)}
_login_failures = {}
_login_lock = threading.Lock()


def login_locked(ip):
    with _login_lock:
        count, locked_until = _login_failures.get(ip, (0, 0))
        return count >= LOGIN_MAX_FAILURES and time.time() < locked_until


def record_login_failure(ip):
    with _login_lock:
        count, _ = _login_failures.get(ip, (0, 0))
        count += 1
        locked_until = (
            time.time() + LOGIN_LOCKOUT_SECONDS if count >= LOGIN_MAX_FAILURES else 0
        )
        _login_failures[ip] = (count, locked_until)


def clear_login_failures(ip):
    with _login_lock:
        _login_failures.pop(ip, None)


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------

_audit_lock = threading.Lock()


def audit(action, target, result):
    line = "{} action={} target={} result={}\n".format(
        time.strftime("%Y-%m-%dT%H:%M:%S%z"), action, target, result
    )
    try:
        with _audit_lock:
            AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
            with open(AUDIT_LOG, "a", encoding="utf-8") as fh:
                fh.write(line)
    except OSError as exc:
        log(f"WARNING: cannot write audit log: {exc}")


_AUDIT_LINE_RE = re.compile(
    r"^(\S+) action=(\S+) target=(\S+) result=(\S+)\s*$"
)


def read_audit_entries(limit=100):
    """Parse the audit log, newest first. Malformed lines are skipped."""
    entries = []
    try:
        with open(AUDIT_LOG, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return entries
    for line in reversed(lines):
        match = _AUDIT_LINE_RE.match(line.strip())
        if not match:
            continue
        timestamp, action, target, result = match.groups()
        entries.append(
            {
                "timestamp": timestamp,
                "action": action,
                "target": target,
                "result": result,
            }
        )
        if len(entries) >= limit:
            break
    return entries


# ---------------------------------------------------------------------------
# Host metrics
# ---------------------------------------------------------------------------

def _read_cpu_times():
    """Returns (total, idle, [(total, idle), ...] per core)."""
    total = idle = 0
    cores = []
    with open("/proc/stat", encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("cpu "):
                values = [int(v) for v in line.split()[1:]]
                idle = values[3] + (values[4] if len(values) > 4 else 0)
                total = sum(values)
            elif re.match(r"cpu\d+ ", line):
                values = [int(v) for v in line.split()[1:]]
                core_idle = values[3] + (values[4] if len(values) > 4 else 0)
                cores.append((sum(values), core_idle))
    return total, idle, cores


def _read_net_bytes():
    rx = tx = 0
    with open("/proc/net/dev", encoding="utf-8") as fh:
        for line in fh.readlines()[2:]:
            iface, _, rest = line.partition(":")
            if iface.strip() == "lo":
                continue
            fields = rest.split()
            rx += int(fields[0])
            tx += int(fields[8])
    return rx, tx


def _read_meminfo():
    info = {}
    with open("/proc/meminfo", encoding="utf-8") as fh:
        for line in fh:
            key, _, rest = line.partition(":")
            info[key] = int(rest.split()[0]) * 1024
    return info


_os_name_cache = None


def _os_pretty_name():
    global _os_name_cache
    if _os_name_cache is None:
        _os_name_cache = platform.system()
        try:
            with open("/etc/os-release", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("PRETTY_NAME="):
                        _os_name_cache = line.split("=", 1)[1].strip().strip('"')
                        break
        except OSError:
            pass
    return _os_name_cache


_mount_cache = None


def _root_mount_info():
    """Device, filesystem, and mountpoint for / from /proc/mounts."""
    global _mount_cache
    if _mount_cache is not None:
        return _mount_cache
    info = {"device": "", "filesystem": "", "mountpoint": "/"}
    try:
        with open("/proc/mounts", encoding="utf-8") as fh:
            for line in fh:
                fields = line.split()
                if len(fields) >= 3 and fields[1] == "/":
                    info = {
                        "device": fields[0],
                        "filesystem": fields[2],
                        "mountpoint": fields[1],
                    }
                    break
    except OSError:
        pass
    _mount_cache = info
    return info


def _read_diskstats(device):
    """Cumulative read/write bytes for the root device from /proc/diskstats.

    Sector counts are 512-byte units. Matches the full device name first,
    then falls back to summing whole-disk rows (sd/vd/nvme/mmcblk) so
    overlay or mapper roots still report real throughput.
    """
    name = os.path.basename(device or "")
    total_read = total_write = 0
    found = False
    try:
        with open("/proc/diskstats", encoding="utf-8") as fh:
            for line in fh:
                fields = line.split()
                if len(fields) < 14:
                    continue
                dev = fields[2]
                if name and dev == name:
                    return int(fields[5]) * 512, int(fields[9]) * 512
                if re.fullmatch(r"(sd[a-z]|vd[a-z]|xvd[a-z]|nvme\d+n\d+|mmcblk\d+)", dev):
                    total_read += int(fields[5]) * 512
                    total_write += int(fields[9]) * 512
                    found = True
    except (OSError, ValueError):
        return 0, 0
    return (total_read, total_write) if found else (0, 0)


class HostSampler:
    """Samples host metrics every few seconds, keeping a short history."""

    def __init__(self):
        self.history = deque(maxlen=HISTORY_SAMPLES)
        self._prev_cpu = None
        self._prev_cores = None
        self._prev_net = None
        self._prev_disk = None
        self.updated_at = 0
        self._prev_time = None
        self._lock = threading.Lock()

    def sample(self):
        now = time.time()
        cpu_total, cpu_idle, cpu_cores = _read_cpu_times()
        net_rx, net_tx = _read_net_bytes()
        cpu_pct = 0.0
        rx_bps = tx_bps = 0.0
        if self._prev_cpu is not None:
            total_delta = cpu_total - self._prev_cpu[0]
            idle_delta = cpu_idle - self._prev_cpu[1]
            if total_delta > 0:
                cpu_pct = max(0.0, min(100.0, 100.0 * (1 - idle_delta / total_delta)))
            elapsed = max(now - self._prev_time, 0.001)
            rx_bps = max(0.0, (net_rx - self._prev_net[0]) / elapsed)
            tx_bps = max(0.0, (net_tx - self._prev_net[1]) / elapsed)
        per_core_pct = []
        if self._prev_cores and len(self._prev_cores) == len(cpu_cores):
            for (tot, idl), (ptot, pidl) in zip(cpu_cores, self._prev_cores):
                delta = tot - ptot
                pct = 100.0 * (1 - (idl - pidl) / delta) if delta > 0 else 0.0
                per_core_pct.append(round(max(0.0, min(100.0, pct)), 1))
        mount = _root_mount_info()
        disk_read, disk_write = _read_diskstats(mount["device"])
        disk_read_bps = disk_write_bps = 0.0
        if self._prev_disk is not None and self._prev_time is not None:
            elapsed = max(now - self._prev_time, 0.001)
            disk_read_bps = max(0.0, (disk_read - self._prev_disk[0]) / elapsed)
            disk_write_bps = max(0.0, (disk_write - self._prev_disk[1]) / elapsed)
        self._prev_cpu = (cpu_total, cpu_idle)
        self._prev_cores = cpu_cores
        self._prev_net = (net_rx, net_tx)
        self._prev_disk = (disk_read, disk_write)
        self._prev_time = now

        mem = _read_meminfo()
        mem_total = mem.get("MemTotal", 0)
        mem_available = mem.get("MemAvailable", 0)
        mem_used = mem_total - mem_available
        swap_total = mem.get("SwapTotal", 0)
        swap_used = swap_total - mem.get("SwapFree", 0)
        disk = shutil.disk_usage("/")
        try:
            vfs = os.statvfs("/")
            inode_total = vfs.f_files
            inode_used = max(0, vfs.f_files - vfs.f_ffree)
        except OSError:
            inode_total = inode_used = 0
        load1, load5, load15 = os.getloadavg()
        with open("/proc/uptime", encoding="utf-8") as fh:
            uptime = float(fh.read().split()[0])

        snapshot = {
            "time": int(now),
            "hostname": socket.gethostname(),
            "os": _os_pretty_name(),
            "arch": platform.machine(),
            "cpu_pct": round(cpu_pct, 1),
            "cpu_count": os.cpu_count() or 1,
            "cpu_per_core": per_core_pct,
            "mem_total": mem_total,
            "mem_used": mem_used,
            "mem_available": mem_available,
            "mem_free": mem.get("MemFree", 0),
            "mem_cached": mem.get("Cached", 0),
            "mem_buffers": mem.get("Buffers", 0),
            "mem_pct": round(100.0 * mem_used / mem_total, 1) if mem_total else 0,
            "swap_total": swap_total,
            "swap_used": swap_used,
            "swap_pct": round(100.0 * swap_used / swap_total, 1) if swap_total else 0,
            "disk_total": disk.total,
            "disk_used": disk.used,
            "disk_free": disk.free,
            "disk_pct": round(100.0 * disk.used / disk.total, 1) if disk.total else 0,
            "disk_device": mount["device"],
            "disk_filesystem": mount["filesystem"],
            "disk_mountpoint": mount["mountpoint"],
            "inode_total": inode_total,
            "inode_used": inode_used,
            "inode_pct": round(100.0 * inode_used / inode_total, 1) if inode_total else 0,
            "disk_read_bps": int(disk_read_bps),
            "disk_write_bps": int(disk_write_bps),
            "disk_read_total": disk_read,
            "disk_write_total": disk_write,
            "load": [round(load1, 2), round(load5, 2), round(load15, 2)],
            "uptime_seconds": int(uptime),
            "net_rx_bps": int(rx_bps),
            "net_tx_bps": int(tx_bps),
            "net_rx_total": net_rx,
            "net_tx_total": net_tx,
        }
        with self._lock:
            self.history.append(snapshot)
            self.updated_at = now
        HISTORY.record_host(snapshot)
        return snapshot

    def current(self):
        with self._lock:
            latest = self.history[-1] if self.history else None
            history = list(self.history)[-150:]  # keep /api/host light
        if latest is None:
            latest = self.sample()
            history = [latest]
        age = time.time() - self.updated_at if self.updated_at else 999
        return {
            "current": latest,
            "history": history,
            "updated_at": int(self.updated_at),
            "stale": age > SAMPLE_INTERVAL_SECONDS * 2.5,
        }

    def run_forever(self):
        while True:
            try:
                self.sample()
            except Exception as exc:  # keep sampling no matter what
                log(f"WARNING: host sampling failed: {exc}")
            time.sleep(SAMPLE_INTERVAL_SECONDS)


SAMPLER = HostSampler()


def _downsample(points, max_points=300):
    """Bucket-average to at most max_points, always keeping the peak."""
    if len(points) <= max_points:
        return points
    bucket = len(points) / max_points
    out = []
    for i in range(max_points):
        chunk = points[int(i * bucket):int((i + 1) * bucket)] or [points[-1]]
        out.append((chunk[len(chunk) // 2][0],
                    round(sum(v for _, v in chunk) / len(chunk), 2)))
    peak_point = max(points, key=lambda pt: pt[1])
    if peak_point not in out:
        out.append(peak_point)
        out.sort(key=lambda pt: pt[0])
    return out


def _series_stats(points):
    """points: [(epoch, value)] -> downsampled points + min/avg/peak."""
    if not points:
        return {"points": [], "min": None, "avg": None, "peak": None, "peak_time": None}
    values = [v for _, v in points]
    peak = max(values)
    peak_time = next(t for t, v in points if v == peak)
    return {
        "points": [[t, v] for t, v in _downsample(points)],
        "min": round(min(values), 2),
        "avg": round(sum(values) / len(values), 2),
        "peak": round(peak, 2),
        "peak_time": peak_time,
    }


class HistoryStore:
    """Memory-bounded time-series ring buffers for charts with peaks.

    Host/network: 1h at 2s. Containers: 1h at 5s, keyed by name, pruned
    when a container disappears. Storage: 24h at 60s.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self.host = deque(maxlen=HISTORY_SAMPLES)
        self.storage = deque(maxlen=STORAGE_HISTORY_SAMPLES)
        self.containers = {}  # name -> {cpu, ram, ram_pct: deque[(t, v)]}

    def record_host(self, snap):
        point = (
            snap["time"],
            snap["cpu_pct"],
            snap["mem_pct"],
            snap.get("swap_pct", 0),
            snap["disk_pct"],
            snap["load"][0],
            snap["net_rx_bps"],
            snap["net_tx_bps"],
        )
        with self._lock:
            self.host.append(point)

    def record_storage(self, disk_total, disk_used):
        pct = round(100.0 * disk_used / disk_total, 2) if disk_total else 0
        with self._lock:
            self.storage.append((int(time.time()), pct, disk_used))

    def record_containers(self, containers):
        now = int(time.time())
        seen = set()
        with self._lock:
            for c in containers:
                name = c.get("name") or ""
                stats = c.get("stats")
                if not name or not stats:
                    continue
                seen.add(name)
                entry = self.containers.get(name)
                if entry is None:
                    entry = {
                        key: deque(maxlen=CONTAINER_HISTORY_SAMPLES)
                        for key in ("cpu", "ram", "ram_pct")
                    }
                    self.containers[name] = entry
                entry["cpu"].append((now, stats["cpu_pct"]))
                entry["ram"].append((now, stats["mem_used"]))
                entry["ram_pct"].append((now, stats["mem_pct"]))
            for name in list(self.containers):
                if name not in seen:
                    del self.containers[name]

    def payload(self, range_seconds):
        cutoff = time.time() - range_seconds
        with self._lock:
            host = [p for p in self.host if p[0] >= cutoff]
            storage = [p for p in self.storage if p[0] >= cutoff]
            containers = {
                name: {k: [pt for pt in dq if pt[0] >= cutoff] for k, dq in e.items()}
                for name, e in self.containers.items()
            }
        keys = ("cpu", "memory", "swap", "disk", "load", "net_down", "net_up")
        return {
            "range_seconds": range_seconds,
            "generated_at": int(time.time()),
            "host": {
                key: _series_stats([(p[0], p[i + 1]) for p in host])
                for i, key in enumerate(keys)
            },
            "storage": {
                "disk_pct": _series_stats([(p[0], p[1]) for p in storage]),
                "disk_used": _series_stats([(p[0], p[2]) for p in storage]),
            },
            "containers": {
                name: {k: _series_stats(pts) for k, pts in e.items()}
                for name, e in containers.items()
            },
        }


HISTORY = HistoryStore()


# ---------------------------------------------------------------------------
# Docker Engine API over the unix socket
# ---------------------------------------------------------------------------

class DockerUnavailable(Exception):
    pass


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path, timeout=10):
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def docker_request(method, path, timeout=10):
    """Returns (status, body_bytes). Raises DockerUnavailable if no socket."""
    if not os.path.exists(DOCKER_SOCK):
        raise DockerUnavailable(f"Docker socket not found: {DOCKER_SOCK}")
    conn = _UnixHTTPConnection(DOCKER_SOCK, timeout=timeout)
    try:
        conn.request(method, path, headers={"Host": "localhost"})
        response = conn.getresponse()
        return response.status, response.read()
    except (OSError, http.client.HTTPException) as exc:
        raise DockerUnavailable(f"Docker API unreachable: {exc}") from exc
    finally:
        conn.close()


def _container_stats(container_id):
    try:
        status, body = docker_request(
            "GET", f"/containers/{quote(container_id)}/stats?stream=false"
        )
        if status != 200:
            return None
        stats = json.loads(body)
    except (DockerUnavailable, ValueError):
        return None

    cpu_pct = 0.0
    try:
        cpu_delta = (
            stats["cpu_stats"]["cpu_usage"]["total_usage"]
            - stats["precpu_stats"]["cpu_usage"]["total_usage"]
        )
        system_delta = (
            stats["cpu_stats"]["system_cpu_usage"]
            - stats["precpu_stats"]["system_cpu_usage"]
        )
        online = stats["cpu_stats"].get("online_cpus") or len(
            stats["cpu_stats"]["cpu_usage"].get("percpu_usage") or [1]
        )
        if system_delta > 0 and cpu_delta >= 0:
            cpu_pct = (cpu_delta / system_delta) * online * 100.0
    except (KeyError, TypeError):
        pass

    mem_used = 0
    mem_limit = 0
    try:
        mem = stats.get("memory_stats", {})
        mem_used = mem.get("usage", 0)
        # Subtract page cache the way `docker stats` does.
        cache = (mem.get("stats") or {}).get("inactive_file") or (
            mem.get("stats") or {}
        ).get("cache", 0)
        mem_used = max(0, mem_used - cache)
        mem_limit = mem.get("limit", 0)
    except (AttributeError, TypeError):
        pass

    return {
        "cpu_pct": round(cpu_pct, 2),
        "mem_used": mem_used,
        "mem_limit": mem_limit,
        "mem_pct": round(100.0 * mem_used / mem_limit, 2) if mem_limit else 0,
    }


def list_containers():
    status, body = docker_request("GET", "/containers/json?all=1")
    if status != 200:
        raise DockerUnavailable(f"Docker API returned HTTP {status}")
    raw = json.loads(body)
    containers = []
    for item in raw:
        names = item.get("Names") or [""]
        name = names[0].lstrip("/")
        status_text = item.get("Status", "")
        health = None
        match = re.search(r"\((healthy|unhealthy|health: starting)\)", status_text)
        if match:
            health = match.group(1).replace("health: ", "")
        ports = []
        seen = set()
        for port in item.get("Ports") or []:
            private = port.get("PrivatePort")
            public = port.get("PublicPort")
            ip = port.get("IP", "")
            proto = port.get("Type", "tcp")
            if public:
                label = f"{ip}:{public}->{private}/{proto}" if ip else f"{public}->{private}/{proto}"
            else:
                label = f"{private}/{proto}"
            if label not in seen:
                seen.add(label)
                ports.append(label)
        labels = item.get("Labels") or {}
        containers.append(
            {
                "id": item.get("Id", "")[:12],
                "name": name,
                "image": item.get("Image", ""),
                "state": item.get("State", ""),
                "status": status_text,
                "health": health,
                "ports": ports,
                "created": item.get("Created"),
                "compose_project": labels.get("com.docker.compose.project"),
                "compose_service": labels.get("com.docker.compose.service"),
                "stats": None,
            }
        )
    running = [c for c in containers if c["state"] == "running"]
    if running:
        with ThreadPoolExecutor(max_workers=min(8, len(running))) as pool:
            results = list(pool.map(lambda c: _container_stats(c["id"]), running))
        for container, stats in zip(running, results):
            container["stats"] = stats
    containers.sort(key=lambda c: (c["state"] != "running", c["name"]))
    return containers


def container_action(container_id, action):
    if action not in ("start", "stop", "restart"):
        raise ValueError(f"Unsupported action: {action}")
    timeout = 30 if action in ("stop", "restart") else 10
    path = f"/containers/{quote(container_id)}/{action}"
    if action in ("stop", "restart"):
        path += "?t=10"
    status, body = docker_request("POST", path, timeout=timeout)
    if status in (204, 304):
        return True, "ok" if status == 204 else "already in desired state"
    message = body.decode("utf-8", "replace").strip()
    try:
        message = json.loads(message).get("message", message)
    except ValueError:
        pass
    return False, f"Docker API HTTP {status}: {message}"


def container_logs(container_id, tail=200):
    path = (
        f"/containers/{quote(container_id)}/logs"
        f"?stdout=1&stderr=1&tail={int(tail)}&timestamps=0"
    )
    status, body = docker_request("GET", path, timeout=15)
    if status != 200:
        raise DockerUnavailable(f"Docker API returned HTTP {status} for logs")
    return _demux_docker_logs(body)


def _demux_docker_logs(body):
    """Strip Docker's 8-byte multiplexed stream headers when present."""
    out = []
    pos = 0
    while pos + 8 <= len(body):
        stream_type = body[pos]
        if stream_type not in (0, 1, 2) or body[pos + 1 : pos + 4] != b"\x00\x00\x00":
            break
        length = int.from_bytes(body[pos + 4 : pos + 8], "big")
        chunk = body[pos + 8 : pos + 8 + length]
        if len(chunk) < length:
            break
        out.append(chunk)
        pos += 8 + length
    if out and pos >= len(body) - 8:
        return b"".join(out).decode("utf-8", "replace")
    return body.decode("utf-8", "replace")


def docker_storage():
    """Disk breakdown from Docker /system/df.

    Returns None when Docker is unreachable; callers must then show only
    host disk used/free and never invent segment sizes. Called only from
    the background cache sampler, never in the request path.
    """
    try:
        status, body = docker_request("GET", "/system/df", timeout=20)
        if status != 200:
            return None
        df = json.loads(body)
    except (DockerUnavailable, ValueError):
        return None
    images = sum(img.get("Size", 0) or 0 for img in df.get("Images") or [])
    volumes = sum(
        ((vol.get("UsageData") or {}).get("Size", 0) or 0)
        for vol in df.get("Volumes") or []
    )
    containers_rw = sum(c.get("SizeRw", 0) or 0 for c in df.get("Containers") or [])
    build_cache = sum(c.get("Size", 0) or 0 for c in df.get("BuildCache") or [])
    volume_rows = sorted(
        (
            {
                "name": vol.get("Name") or "",
                "size": (vol.get("UsageData") or {}).get("Size", 0) or 0,
            }
            for vol in df.get("Volumes") or []
        ),
        key=lambda row: row["size"],
        reverse=True,
    )
    return {
        "images": images,
        "images_count": len(df.get("Images") or []),
        "volumes": volumes,
        "volumes_count": len(df.get("Volumes") or []),
        "containers_rw": containers_rw,
        "containers_count": len(df.get("Containers") or []),
        "build_cache": build_cache,
        "build_cache_count": len(df.get("BuildCache") or []),
        "largest_volumes": volume_rows[:5],
    }


# ---------------------------------------------------------------------------
# Compose projects and background jobs
# ---------------------------------------------------------------------------

def _project_name(compose_file):
    try:
        with open(compose_file, encoding="utf-8") as fh:
            for line in fh:
                match = re.match(r"^name:\s*['\"]?([A-Za-z0-9_.-]+)['\"]?\s*$", line)
                if match:
                    return match.group(1)
                if re.match(r"^\S", line) and not line.startswith("#"):
                    # Keep scanning only the top-level preamble.
                    if line.startswith("services:"):
                        break
    except OSError:
        pass
    return re.sub(r"[^a-z0-9_-]", "", compose_file.parent.name.lower()) or compose_file.parent.name


def _project_record(root_path, filename):
    rel = root_path.relative_to(SRV_DIR).as_posix()
    compose_file = root_path / filename
    return {
        "key": base64.urlsafe_b64encode(rel.encode()).decode(),
        "name": _project_name(compose_file),
        "dir_name": root_path.name,
        "path": str(root_path),
        "relative_path": rel,
        "compose_file": filename,
        "is_git": (root_path / ".git").exists(),
        "has_env": (root_path / ".env").is_file(),
    }


def validate_project_path(raw_path):
    """Validate a relative project directory under SRV_DIR.

    Returns (normalized_rel, target_path, error_message).
    """
    rel = (raw_path or "").strip().strip("/")
    if not rel or "\\" in rel:
        return None, None, "Project directory is required (use lowercase letters, digits, hyphens, or /)."
    if not PROJECT_PATH_RE.match(rel):
        return (
            None,
            None,
            "Invalid directory name. Use lowercase letters, digits, '.', '_', '-', up to 3 levels deep.",
        )
    parts = rel.split("/")
    if any(part in (".", "..") or part.startswith(".") for part in parts):
        return None, None, "Hidden or relative path segments are not allowed."
    if parts[0] in RESERVED_PROJECT_DIRS:
        return None, None, f"Directory '{parts[0]}' is reserved for panel files."
    srv_root = SRV_DIR.resolve()
    target = (srv_root / rel).resolve()
    if srv_root not in target.parents:
        return None, None, "Project directory must stay inside ~/srv."
    audit_parent = AUDIT_LOG.parent.resolve()
    if (
        target == audit_parent
        or target in audit_parent.parents
        or (srv_root in audit_parent.parents and audit_parent in target.parents)
    ):
        return None, None, "Project directory cannot overlap the panel audit log directory."
    return rel, target, None


def validate_git_url(raw_url):
    url = (raw_url or "").strip()
    if not url or len(url) > 500:
        return None, "Repository URL is required."
    if url.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in url):
        return None, "Invalid repository URL."
    if url.startswith(("https://", "http://", "ssh://")):
        parsed = urlparse(url)
        if not parsed.netloc:
            return None, "Repository URL must include a host."
        return url, None
    if GIT_SCP_RE.match(url) and ".." not in url:
        return url, None
    return None, "Use an https://, http://, ssh://, or git@host:org/repo.git URL."


def validate_git_branch(raw_branch):
    branch = (raw_branch or "").strip()
    if not branch:
        return "", None
    if ".." in branch or branch.endswith("/") or not GIT_BRANCH_RE.match(branch):
        return None, "Invalid branch name."
    return branch, None


def _write_env_file(project_dir, env_content):
    """Write .env with mode 0600. Contents are never read back or logged."""
    if not env_content or not env_content.strip():
        return False
    text = env_content.replace("\r\n", "\n")
    if not text.endswith("\n"):
        text += "\n"
    env_path = Path(project_dir) / ".env"
    with open(env_path, "w", encoding="utf-8") as fh:
        fh.write(text)
    try:
        os.chmod(env_path, 0o600)
    except OSError:
        pass
    return True


def validate_compose_content(content, project_dir=None):
    """Validate Compose YAML size and syntax using `docker compose config -q` when available."""
    if not isinstance(content, str) or not content.strip():
        return "Compose file cannot be empty."
    raw = content.encode("utf-8")
    if len(raw) > MAX_COMPOSE_BYTES:
        return f"Compose file exceeds the {MAX_COMPOSE_BYTES // 1024} KiB limit."
    if not re.search(r"(?m)^\s*services\s*:", content):
        return "Compose file must define a top-level 'services:' section."
    tmp_path = None
    try:
        work_dir = Path(project_dir) if project_dir and Path(project_dir).is_dir() else None
        if work_dir:
            tmp_path = work_dir / f".oracle-panel-check-{secrets.token_hex(4)}.yaml"
            tmp_path.write_text(content, encoding="utf-8")
            cwd = str(work_dir)
        else:
            fd, name = tempfile.mkstemp(prefix="oracle-panel-", suffix=".yaml")
            os.close(fd)
            tmp_path = Path(name)
            tmp_path.write_text(content, encoding="utf-8")
            cwd = str(tmp_path.parent)
        proc = subprocess.run(
            ["docker", "compose", "-f", str(tmp_path), "config", "-q"],
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "Invalid Compose YAML").strip()
            return f"Compose validation failed: {err[:400]}"
    except FileNotFoundError:
        # Docker CLI not installed on this host (e.g. local Windows preview).
        pass
    except (OSError, subprocess.TimeoutExpired) as exc:
        log(f"WARNING: compose validation skipped: {exc}")
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
    return None


def create_project(raw_path, compose_file, content, env_content=""):
    rel, target, error = validate_project_path(raw_path)
    if error:
        return None, error, 400
    filename = (compose_file or "compose.yaml").strip()
    if filename not in COMPOSE_FILENAMES:
        return None, f"Compose filename must be one of: {', '.join(COMPOSE_FILENAMES)}.", 400
    if target.exists():
        return None, f"Directory ~/srv/{rel} already exists.", 409
    content_text = content.replace("\r\n", "\n")
    if not content_text.endswith("\n"):
        content_text += "\n"
    val_err = validate_compose_content(content_text)
    if val_err:
        return None, val_err, 400
    try:
        target.mkdir(parents=True, exist_ok=False)
        (target / filename).write_text(content_text, encoding="utf-8")
        _write_env_file(target, env_content)
    except OSError as exc:
        return None, f"Failed to write project files: {exc}", 500
    project = _project_record(target, filename)
    audit("project.create", rel, "succeeded")
    refresh_caches_soon()
    return project, None, 201


def update_project_compose(project, content, env_content=""):
    target = Path(project["path"])
    compose_path = target / project["compose_file"]
    content_text = content.replace("\r\n", "\n")
    if not content_text.endswith("\n"):
        content_text += "\n"
    val_err = validate_compose_content(content_text, project_dir=target)
    if val_err:
        return None, val_err, 400
    try:
        tmp = target / f".{project['compose_file']}.tmp-{secrets.token_hex(4)}"
        tmp.write_text(content_text, encoding="utf-8")
        os.replace(tmp, compose_path)
        _write_env_file(target, env_content)
    except OSError as exc:
        return None, f"Failed to save compose file: {exc}", 500
    updated = _project_record(target, project["compose_file"])
    audit("project.update", project["relative_path"], "succeeded")
    refresh_caches_soon()
    return updated, None, 200


def discover_projects():
    projects = []
    if not SRV_DIR.is_dir():
        return projects
    for root, dirs, files in os.walk(SRV_DIR):
        root_path = Path(root)
        rel_parts = root_path.relative_to(SRV_DIR).parts
        depth = len(rel_parts)
        dirs[:] = [
            d for d in dirs
            if not d.startswith(".") and not (depth == 0 and d in RESERVED_PROJECT_DIRS)
        ]
        if depth >= 3:
            dirs[:] = []
        for filename in COMPOSE_FILENAMES:
            if filename in files:
                projects.append(_project_record(root_path, filename))
                break
    projects.sort(key=lambda p: p["relative_path"])
    return projects


def find_project(key):
    try:
        rel = base64.urlsafe_b64decode(key.encode()).decode()
    except (ValueError, UnicodeDecodeError):
        return None
    # Reject path traversal outside SRV_DIR.
    candidate = (SRV_DIR / rel).resolve()
    if SRV_DIR.resolve() not in candidate.parents and candidate != SRV_DIR.resolve():
        return None
    for project in discover_projects():
        if project["relative_path"] == rel:
            return project
    return None


class JobManager:
    def __init__(self):
        self.jobs = {}
        self._lock = threading.Lock()

    def start(self, project, action):
        with self._lock:
            for job in self.jobs.values():
                if job["project"] == project["relative_path"] and job["status"] == "running":
                    return None, "A job is already running for this project."
            job_id = secrets.token_hex(6)
            job = {
                "id": job_id,
                "project": project["relative_path"],
                "action": action,
                "status": "running",
                "started_at": int(time.time()),
                "finished_at": None,
                "output": [],
            }
            self.jobs[job_id] = job
        thread = threading.Thread(
            target=self._run, args=(job, project, action), daemon=True
        )
        thread.start()
        return job, None

    def start_clone(self, rel, target, repo_url, branch="", env_content="", deploy=False):
        with self._lock:
            for job in self.jobs.values():
                if job["project"] == rel and job["status"] == "running":
                    return None, "A job is already running for this project."
            job_id = secrets.token_hex(6)
            job = {
                "id": job_id,
                "project": rel,
                "action": "clone",
                "status": "running",
                "started_at": int(time.time()),
                "finished_at": None,
                "output": [],
            }
            self.jobs[job_id] = job
        thread = threading.Thread(
            target=self._run_clone,
            args=(job, rel, target, repo_url, branch, env_content, deploy),
            daemon=True,
        )
        thread.start()
        return job, None

    def list_running(self):
        with self._lock:
            return [
                {**job, "output": list(job["output"])}
                for job in self.jobs.values()
                if job["status"] == "running"
            ]

    def get(self, job_id):
        with self._lock:
            job = self.jobs.get(job_id)
            if job is None:
                return None
            return {**job, "output": list(job["output"])}

    def _append(self, job, line):
        with self._lock:
            job["output"].append(line.rstrip("\n"))
            if len(job["output"]) > 500:
                del job["output"][: len(job["output"]) - 500]

    def _run_cmd(self, job, command, cwd):
        self._append(job, f"$ {' '.join(command)}  (in {cwd})")
        env = dict(os.environ)
        env["GIT_TERMINAL_PROMPT"] = "0"
        try:
            proc = subprocess.Popen(
                command,
                cwd=str(cwd),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            assert proc.stdout is not None
            for line in proc.stdout:
                self._append(job, line)
            return_code = proc.wait()
        except OSError as exc:
            self._append(job, f"ERROR: cannot run {command[0]}: {exc}")
            return 1
        if return_code != 0:
            self._append(job, f"Command failed with exit code {return_code}.")
        return return_code

    def _run(self, job, project, action):
        compose = ["docker", "compose", "-f", project["compose_file"]]
        if action == "redeploy":
            commands = [compose + ["pull"], compose + ["up", "-d"]]
        elif action == "git-deploy":
            commands = [["git", "pull", "--ff-only"], compose + ["pull"], compose + ["up", "-d"]]
        elif action == "up":
            commands = [compose + ["up", "-d"]]
        elif action == "down":
            commands = [compose + ["down"]]
        else:
            commands = []
        audit(f"project.{action}", project["relative_path"], "started")
        success = True
        for command in commands:
            if self._run_cmd(job, command, project["path"]) != 0:
                success = False
                break
        with self._lock:
            job["status"] = "succeeded" if success else "failed"
            job["finished_at"] = int(time.time())
        audit(
            f"project.{action}",
            project["relative_path"],
            "succeeded" if success else "failed",
        )
        refresh_caches_soon()

    def _run_clone(self, job, rel, target, repo_url, branch, env_content, deploy):
        audit("project.clone", rel, "started")
        success = True
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            self._append(job, f"ERROR: cannot create parent directory: {exc}")
            success = False
        if success:
            cmd = ["git", "clone"]
            if branch:
                cmd += ["--branch", branch]
            cmd += ["--", repo_url, str(target)]
            if self._run_cmd(job, cmd, target.parent) != 0:
                success = False
        if success and env_content and env_content.strip():
            try:
                _write_env_file(target, env_content)
                self._append(job, "Wrote .env (mode 600; contents hidden).")
            except OSError as exc:
                self._append(job, f"ERROR: cannot write .env: {exc}")
                success = False
        if success and deploy:
            compose_name = next((f for f in COMPOSE_FILENAMES if (target / f).is_file()), None)
            if not compose_name:
                self._append(
                    job,
                    "No Compose file (compose.yaml / docker-compose.yml) found in repository root.",
                )
                success = False
            else:
                compose = ["docker", "compose", "-f", compose_name]
                for command in (compose + ["pull"], compose + ["up", "-d"]):
                    if self._run_cmd(job, command, target) != 0:
                        success = False
                        break
        with self._lock:
            job["status"] = "succeeded" if success else "failed"
            job["finished_at"] = int(time.time())
        audit("project.clone", rel, "succeeded" if success else "failed")
        refresh_caches_soon()


JOBS = JobManager()


# ---------------------------------------------------------------------------
# Background cache: API responses never block on Docker
# ---------------------------------------------------------------------------

class BackgroundCache:
    """Periodically refreshes a producer's result in a daemon thread.

    get() returns instantly with the last good data plus updated_at/stale/
    error metadata. Producer failures keep the last good value.
    """

    def __init__(self, name, interval, producer):
        self.name = name
        self.interval = interval
        self.producer = producer
        self._data = None
        self._updated_at = 0.0
        self._error = None
        self._lock = threading.Lock()
        self._wake = threading.Event()

    def refresh_now(self):
        self._wake.set()

    def _refresh(self):
        try:
            data = self.producer()
            error = data.get("error") if isinstance(data, dict) else None
        except Exception as exc:  # keep last good data, note the error
            data, error = None, str(exc)
        with self._lock:
            if data is not None:
                self._data = data
                self._updated_at = time.time()
            self._error = error

    def run_forever(self):
        while True:
            self._refresh()
            self._wake.wait(self.interval)
            self._wake.clear()

    def get(self):
        with self._lock:
            data, updated_at, error = self._data, self._updated_at, self._error
        age = time.time() - updated_at if updated_at else 999
        result = dict(data) if isinstance(data, dict) else {"data": data}
        result["updated_at"] = int(updated_at)
        result["stale"] = data is None or age > self.interval * 2.5
        if error and "error" not in result:
            result["error"] = error
        return result


def _produce_containers():
    try:
        containers = list_containers()
        HISTORY.record_containers(containers)
        return {"containers": containers}
    except DockerUnavailable as exc:
        return {"containers": [], "error": str(exc)}


def _produce_projects():
    projects = discover_projects()
    entries = read_audit_entries(limit=200)
    for project in projects:
        project["last_deployment"] = next(
            (
                e
                for e in entries
                if e["target"] == project["relative_path"]
                and e["action"].startswith("project.")
                and e["result"] != "started"
            ),
            None,
        )
    return {"projects": projects}


def _produce_storage():
    host = SAMPLER.current()["current"]
    HISTORY.record_storage(host["disk_total"], host["disk_used"])
    return {
        "disk_total": host["disk_total"],
        "disk_used": host["disk_used"],
        "disk_free": host.get("disk_free", 0),
        "docker": docker_storage(),
    }


def _produce_deployments():
    return {
        "entries": read_audit_entries(limit=100),
        "running_jobs": JOBS.list_running(),
    }


CONTAINERS_CACHE = BackgroundCache("containers", 5, _produce_containers)
PROJECTS_CACHE = BackgroundCache("projects", 15, _produce_projects)
STORAGE_CACHE = BackgroundCache("storage", 60, _produce_storage)
DEPLOYMENTS_CACHE = BackgroundCache("deployments", 10, _produce_deployments)
ALL_CACHES = (CONTAINERS_CACHE, PROJECTS_CACHE, STORAGE_CACHE, DEPLOYMENTS_CACHE)


def refresh_caches_soon():
    for cache in ALL_CACHES:
        cache.refresh_now()


# ---------------------------------------------------------------------------
# API Monitoring (Uptime Kuma-style hourly status bars + SQLite storage)
# ---------------------------------------------------------------------------

def parse_expected_status(spec):
    """Parse an expected HTTP status specification like '200-299' or '200,201,204'.

    Returns (normalized_spec, matcher_fn). Raises ValueError on invalid input.
    """
    raw = (spec or "200-299").strip()
    if not raw:
        raw = "200-299"
    ranges = []
    tokens = []
    for part in raw.split(","):
        item = part.strip()
        if not item:
            continue
        if "-" in item:
            lo_s, _, hi_s = item.partition("-")
            try:
                lo, hi = int(lo_s.strip()), int(hi_s.strip())
            except ValueError as exc:
                raise ValueError(f"Invalid status range: {item}") from exc
            if lo < 100 or hi > 599 or lo > hi:
                raise ValueError(f"Status range out of bounds (100-599): {item}")
            ranges.append((lo, hi))
            tokens.append(f"{lo}-{hi}")
        else:
            try:
                code = int(item)
            except ValueError as exc:
                raise ValueError(f"Invalid status code: {item}") from exc
            if code < 100 or code > 599:
                raise ValueError(f"Status code out of bounds (100-599): {item}")
            ranges.append((code, code))
            tokens.append(str(code))
    if not ranges:
        raise ValueError("Expected status must specify at least one HTTP code or range.")
    normalized = ",".join(tokens)
    return normalized, (lambda c: any(lo <= c <= hi for lo, hi in ranges))


def _sanitize_headers(raw_headers):
    if raw_headers is None or raw_headers == "":
        return {}
    if isinstance(raw_headers, str):
        try:
            raw_headers = json.loads(raw_headers)
        except ValueError as exc:
            raise ValueError("Custom headers must be a valid JSON object.") from exc
    if not isinstance(raw_headers, dict):
        raise ValueError("Custom headers must be a JSON object of key/value pairs.")
    if len(raw_headers) > MONITOR_MAX_HEADERS:
        raise ValueError(f"At most {MONITOR_MAX_HEADERS} custom headers are allowed.")
    cleaned = {}
    for k, v in raw_headers.items():
        ks = str(k).strip()
        vs = str(v).strip()
        if not ks:
            continue
        if any(ch in ks for ch in ("\r", "\n", "\x00")) or any(ch in vs for ch in ("\r", "\n", "\x00")):
            raise ValueError("Header names and values cannot contain newlines.")
        if len(ks) > 120 or len(vs) > 1024:
            raise ValueError("Header name or value is too long.")
        cleaned[ks] = vs
    return cleaned


def validate_monitor_payload(payload):
    """Validate and normalize monitor create/update fields. Returns (data, error)."""
    if not isinstance(payload, dict):
        return None, "Invalid monitor payload."
    name = str(payload.get("name") or "").strip()
    if not name or len(name) > 80:
        return None, "Monitor name is required (1 to 80 characters)."
    url = str(payload.get("url") or "").strip()
    if not url or len(url) > 1000:
        return None, "URL is required (max 1000 characters)."
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        return None, "URL cannot contain spaces or control characters."
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None, "URL must start with http:// or https:// and include a host."
    method = str(payload.get("method") or "GET").strip().upper()
    if method not in MONITOR_METHODS:
        return None, f"Method must be one of: {', '.join(MONITOR_METHODS)}."
    group_name = str(payload.get("group_name") or "").strip()
    if len(group_name) > 50:
        return None, "Group name must be 50 characters or fewer."
    try:
        interval_seconds = int(payload.get("interval_seconds", 60))
    except (TypeError, ValueError):
        return None, "Interval must be a number of seconds."
    if interval_seconds < MONITOR_MIN_INTERVAL or interval_seconds > MONITOR_MAX_INTERVAL:
        return None, f"Interval must be between {MONITOR_MIN_INTERVAL} and {MONITOR_MAX_INTERVAL} seconds."
    try:
        timeout_seconds = int(payload.get("timeout_seconds", 10))
    except (TypeError, ValueError):
        return None, "Timeout must be a number of seconds."
    if timeout_seconds < MONITOR_MIN_TIMEOUT or timeout_seconds > MONITOR_MAX_TIMEOUT:
        return None, f"Timeout must be between {MONITOR_MIN_TIMEOUT} and {MONITOR_MAX_TIMEOUT} seconds."
    try:
        expected_status, _ = parse_expected_status(payload.get("expected_status", "200-299"))
    except ValueError as exc:
        return None, str(exc)
    keyword = str(payload.get("keyword") or "").strip()
    if len(keyword) > 200:
        return None, "Keyword must be 200 characters or fewer."
    try:
        headers = _sanitize_headers(payload.get("headers"))
    except ValueError as exc:
        return None, str(exc)
    body = str(payload.get("body") or "")
    if len(body.encode("utf-8")) > MONITOR_MAX_BODY_BYTES:
        return None, f"Request body exceeds {MONITOR_MAX_BODY_BYTES // 1024} KiB limit."
    return {
        "name": name,
        "url": url,
        "method": method,
        "group_name": group_name,
        "interval_seconds": interval_seconds,
        "timeout_seconds": timeout_seconds,
        "expected_status": expected_status,
        "keyword": keyword,
        "headers_json": json.dumps(headers, separators=(",", ":")),
        "body": body,
        "verify_tls": 1 if payload.get("verify_tls", True) else 0,
        "follow_redirects": 1 if payload.get("follow_redirects", True) else 0,
        "enabled": 1 if payload.get("enabled", True) else 0,
        "is_public": 1 if payload.get("is_public", True) else 0,
        "show_url_public": 1 if payload.get("show_url_public", False) else 0,
    }, None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _sanitize_public_error(error, status_code):
    if status_code is not None:
        return f"HTTP {status_code}"
    text = (error or "").strip()
    low = text.lower()
    if "timed out" in low or "timeout" in low:
        return "Connection timed out"
    if "refused" in low:
        return "Connection refused"
    if "dns" in low or "name or service" in low or "getaddrinfo" in low:
        return "DNS resolution failed"
    if "ssl" in low or "tls" in low or "certificate" in low:
        return "TLS error"
    if "keyword" in low:
        return "Unexpected response body"
    return "Request failed" if text else ""


def perform_http_check(monitor):
    """Execute one HTTP check against monitor config using Python stdlib."""
    checked_at = int(time.time())
    started = time.perf_counter()
    _, status_matches = parse_expected_status(monitor.get("expected_status", "200-299"))
    method = (monitor.get("method") or "GET").upper()
    url = monitor["url"]
    timeout = max(1, min(MONITOR_MAX_TIMEOUT, int(monitor.get("timeout_seconds") or 10)))
    keyword = monitor.get("keyword") or ""
    body_text = monitor.get("body") or ""
    data = body_text.encode("utf-8") if body_text and method in ("POST", "PUT", "PATCH", "DELETE") else None
    try:
        custom_headers = json.loads(monitor.get("headers_json") or "{}")
        if not isinstance(custom_headers, dict):
            custom_headers = {}
    except ValueError:
        custom_headers = {}
    req_headers = {"User-Agent": f"OraclePanel-Monitor/{VERSION}", "Accept": "*/*"}
    for k, v in custom_headers.items():
        req_headers[str(k)] = str(v)
    if data is not None and not any(k.lower() == "content-type" for k in req_headers):
        req_headers["Content-Type"] = "application/json"

    handlers = []
    parsed_target = urlparse(url)
    if (parsed_target.hostname or "").lower() in ("localhost", "127.0.0.1", "::1"):
        handlers.append(urllib.request.ProxyHandler({}))
    if not monitor.get("verify_tls", 1):
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    if not monitor.get("follow_redirects", 1):
        handlers.append(_NoRedirectHandler())
    opener = urllib.request.build_opener(*handlers)
    request = urllib.request.Request(url, data=data, headers=req_headers, method=method)

    status_code = None
    body_sample = ""
    error = ""
    ok = False
    try:
        with opener.open(request, timeout=timeout) as resp:
            status_code = getattr(resp, "status", None) or resp.getcode()
            if keyword and method != "HEAD":
                body_sample = resp.read(MONITOR_MAX_RESPONSE_READ).decode("utf-8", "replace")
            else:
                resp.read(1024)
    except urllib.error.HTTPError as exc:
        status_code = exc.code
        if keyword and method != "HEAD":
            try:
                body_sample = exc.read(MONITOR_MAX_RESPONSE_READ).decode("utf-8", "replace")
            except OSError:
                body_sample = ""
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, socket.timeout) or isinstance(reason, TimeoutError):
            error = f"Connection timed out ({timeout}s)"
        elif isinstance(reason, ssl.SSLError):
            error = f"TLS error: {reason.reason or reason}"[:180]
        elif isinstance(reason, socket.gaierror):
            error = "DNS resolution failed"
        elif isinstance(reason, ConnectionRefusedError):
            error = "Connection refused"
        else:
            error = str(reason or exc)[:180]
    except (socket.timeout, TimeoutError):
        error = f"Connection timed out ({timeout}s)"
    except (http.client.HTTPException, OSError) as exc:
        error = str(exc)[:180]

    latency_ms = max(1, int(round((time.perf_counter() - started) * 1000)))
    if status_code is not None:
        if status_matches(status_code):
            if keyword and keyword not in body_sample:
                ok = False
                error = f"Keyword not found (HTTP {status_code})"
            else:
                ok = True
                error = ""
        else:
            ok = False
            error = f"HTTP {status_code} (expected {monitor.get('expected_status', '200-299')})"
    return {
        "checked_at": checked_at,
        "ok": 1 if ok else 0,
        "status_code": status_code,
        "latency_ms": latency_ms,
        "error": error,
    }


DEFAULT_MONITOR_SETTINGS = {
    "public_enabled": "1",
    "public_title": "API Status",
    "public_description": "Live availability and hourly uptime status for monitored services.",
}


class MonitorManager:
    """SQLite-backed API monitor store and background probe scheduler."""

    def __init__(self, db_path=None):
        self._db_path = Path(db_path) if db_path else MONITORS_DB
        self._db_lock = threading.Lock()
        self._conn = None
        self._state_lock = threading.Lock()
        self._next_check_at = {}
        self._in_flight = set()
        self._last_prune_at = 0.0
        self._pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="monitor")
        self._wake = threading.Event()

    def _db(self):
        if self._conn is None:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self._db_path), timeout=15, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS monitors (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL,
                    method TEXT NOT NULL DEFAULT 'GET',
                    group_name TEXT NOT NULL DEFAULT '',
                    interval_seconds INTEGER NOT NULL DEFAULT 60,
                    timeout_seconds INTEGER NOT NULL DEFAULT 10,
                    expected_status TEXT NOT NULL DEFAULT '200-299',
                    keyword TEXT NOT NULL DEFAULT '',
                    headers_json TEXT NOT NULL DEFAULT '{}',
                    body TEXT NOT NULL DEFAULT '',
                    verify_tls INTEGER NOT NULL DEFAULT 1,
                    follow_redirects INTEGER NOT NULL DEFAULT 1,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    is_public INTEGER NOT NULL DEFAULT 1,
                    show_url_public INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS monitor_checks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    monitor_id TEXT NOT NULL,
                    checked_at INTEGER NOT NULL,
                    ok INTEGER NOT NULL,
                    status_code INTEGER,
                    latency_ms INTEGER NOT NULL,
                    error TEXT NOT NULL DEFAULT '',
                    FOREIGN KEY (monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_checks_monitor_time
                    ON monitor_checks(monitor_id, checked_at DESC);
                CREATE INDEX IF NOT EXISTS idx_checks_ok_time
                    ON monitor_checks(ok, checked_at DESC);
                CREATE TABLE IF NOT EXISTS monitor_hourly (
                    monitor_id TEXT NOT NULL,
                    hour_epoch INTEGER NOT NULL,
                    total_checks INTEGER NOT NULL DEFAULT 0,
                    up_checks INTEGER NOT NULL DEFAULT 0,
                    down_checks INTEGER NOT NULL DEFAULT 0,
                    latency_sum_ms INTEGER NOT NULL DEFAULT 0,
                    latency_min_ms INTEGER,
                    latency_max_ms INTEGER,
                    last_status_code INTEGER,
                    last_error TEXT NOT NULL DEFAULT '',
                    last_checked_at INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (monitor_id, hour_epoch),
                    FOREIGN KEY (monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_hourly_time
                    ON monitor_hourly(hour_epoch);
                CREATE TABLE IF NOT EXISTS monitor_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            for k, v in DEFAULT_MONITOR_SETTINGS.items():
                conn.execute(
                    "INSERT OR IGNORE INTO monitor_settings(key, value) VALUES (?, ?)",
                    (k, v),
                )
            conn.commit()
            self._conn = conn
        return self._conn

    def get_settings(self):
        with self._db_lock:
            rows = self._db().execute("SELECT key, value FROM monitor_settings").fetchall()
        raw = dict(DEFAULT_MONITOR_SETTINGS)
        for row in rows:
            raw[row["key"]] = row["value"]
        return {
            "public_enabled": raw.get("public_enabled", "1") == "1",
            "public_title": raw.get("public_title", DEFAULT_MONITOR_SETTINGS["public_title"]),
            "public_description": raw.get(
                "public_description", DEFAULT_MONITOR_SETTINGS["public_description"]
            ),
            "public_url_path": "/status",
            "public_listener": f"{PUBLIC_BIND}:{PUBLIC_PORT}" if PUBLIC_PORT > 0 else None,
        }

    def update_settings(self, payload):
        if not isinstance(payload, dict):
            return None, "Invalid settings payload."
        public_enabled = "1" if payload.get("public_enabled", True) else "0"
        title = str(payload.get("public_title") or "").strip() or DEFAULT_MONITOR_SETTINGS["public_title"]
        desc = str(payload.get("public_description") or "").strip()
        if len(title) > 80:
            return None, "Public page title must be 80 characters or fewer."
        if len(desc) > 240:
            return None, "Public page description must be 240 characters or fewer."
        with self._db_lock:
            conn = self._db()
            for k, v in (
                ("public_enabled", public_enabled),
                ("public_title", title),
                ("public_description", desc),
            ):
                conn.execute(
                    "INSERT INTO monitor_settings(key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (k, v),
                )
            conn.commit()
        audit("monitor.settings", "public-status", "succeeded")
        return self.get_settings(), None

    def _row_to_monitor(self, row):
        try:
            headers = json.loads(row["headers_json"] or "{}")
            if not isinstance(headers, dict):
                headers = {}
        except ValueError:
            headers = {}
        return {
            "id": row["id"],
            "name": row["name"],
            "url": row["url"],
            "method": row["method"],
            "group_name": row["group_name"],
            "interval_seconds": row["interval_seconds"],
            "timeout_seconds": row["timeout_seconds"],
            "expected_status": row["expected_status"],
            "keyword": row["keyword"],
            "headers": headers,
            "body": row["body"],
            "verify_tls": bool(row["verify_tls"]),
            "follow_redirects": bool(row["follow_redirects"]),
            "enabled": bool(row["enabled"]),
            "is_public": bool(row["is_public"]),
            "show_url_public": bool(row["show_url_public"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def get_monitor(self, monitor_id):
        if not MONITOR_ID_RE.match(monitor_id or ""):
            return None
        with self._db_lock:
            row = self._db().execute(
                "SELECT * FROM monitors WHERE id = ?", (monitor_id,)
            ).fetchone()
        return dict(row) if row else None

    def create_monitor(self, payload):
        data, err = validate_monitor_payload(payload)
        if err:
            return None, err, 400
        now = int(time.time())
        monitor_id = secrets.token_hex(6)
        with self._db_lock:
            conn = self._db()
            conn.execute(
                """
                INSERT INTO monitors (
                    id, name, url, method, group_name, interval_seconds, timeout_seconds,
                    expected_status, keyword, headers_json, body, verify_tls,
                    follow_redirects, enabled, is_public, show_url_public,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    monitor_id, data["name"], data["url"], data["method"],
                    data["group_name"], data["interval_seconds"], data["timeout_seconds"],
                    data["expected_status"], data["keyword"], data["headers_json"],
                    data["body"], data["verify_tls"], data["follow_redirects"],
                    data["enabled"], data["is_public"], data["show_url_public"],
                    now, now,
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
        with self._state_lock:
            self._next_check_at[monitor_id] = 0
        self._wake.set()
        audit("monitor.create", data["name"].replace(" ", "_"), "succeeded")
        return self._row_to_monitor(row), None, 201

    def update_monitor(self, monitor_id, payload):
        if not MONITOR_ID_RE.match(monitor_id or ""):
            return None, "Invalid monitor id.", 400
        data, err = validate_monitor_payload(payload)
        if err:
            return None, err, 400
        now = int(time.time())
        with self._db_lock:
            conn = self._db()
            cur = conn.execute(
                """
                UPDATE monitors SET
                    name=?, url=?, method=?, group_name=?, interval_seconds=?,
                    timeout_seconds=?, expected_status=?, keyword=?, headers_json=?,
                    body=?, verify_tls=?, follow_redirects=?, enabled=?, is_public=?,
                    show_url_public=?, updated_at=?
                WHERE id=?
                """,
                (
                    data["name"], data["url"], data["method"], data["group_name"],
                    data["interval_seconds"], data["timeout_seconds"],
                    data["expected_status"], data["keyword"], data["headers_json"],
                    data["body"], data["verify_tls"], data["follow_redirects"],
                    data["enabled"], data["is_public"], data["show_url_public"],
                    now, monitor_id,
                ),
            )
            conn.commit()
            if cur.rowcount == 0:
                return None, "Monitor not found.", 404
            row = conn.execute("SELECT * FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
        with self._state_lock:
            if data["enabled"]:
                self._next_check_at[monitor_id] = 0
            else:
                self._next_check_at.pop(monitor_id, None)
        self._wake.set()
        audit("monitor.update", data["name"].replace(" ", "_"), "succeeded")
        return self._row_to_monitor(row), None, 200

    def delete_monitor(self, monitor_id):
        if not MONITOR_ID_RE.match(monitor_id or ""):
            return False, "Invalid monitor id.", 400
        with self._db_lock:
            conn = self._db()
            row = conn.execute("SELECT name FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
            if row is None:
                return False, "Monitor not found.", 404
            conn.execute("DELETE FROM monitors WHERE id = ?", (monitor_id,))
            conn.commit()
        with self._state_lock:
            self._next_check_at.pop(monitor_id, None)
        audit("monitor.delete", row["name"].replace(" ", "_"), "succeeded")
        return True, None, 200

    def toggle_monitor(self, monitor_id):
        if not MONITOR_ID_RE.match(monitor_id or ""):
            return None, "Invalid monitor id.", 400
        now = int(time.time())
        with self._db_lock:
            conn = self._db()
            row = conn.execute("SELECT name, enabled FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
            if row is None:
                return None, "Monitor not found.", 404
            new_enabled = 0 if row["enabled"] else 1
            conn.execute(
                "UPDATE monitors SET enabled = ?, updated_at = ? WHERE id = ?",
                (new_enabled, now, monitor_id),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
        with self._state_lock:
            if new_enabled:
                self._next_check_at[monitor_id] = 0
            else:
                self._next_check_at.pop(monitor_id, None)
        self._wake.set()
        audit(
            "monitor.resume" if new_enabled else "monitor.pause",
            row["name"].replace(" ", "_"),
            "succeeded",
        )
        return self._row_to_monitor(updated), None, 200

    def record_check(self, monitor_id, result):
        checked_at = int(result["checked_at"])
        ok = 1 if result["ok"] else 0
        up_inc = 1 if ok else 0
        down_inc = 0 if ok else 1
        status_code = result.get("status_code")
        latency_ms = max(0, int(result.get("latency_ms") or 0))
        error = str(result.get("error") or "")[:240]
        hour_epoch = (checked_at // 3600) * 3600
        with self._db_lock:
            conn = self._db()
            exists = conn.execute("SELECT 1 FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
            if not exists:
                return
            conn.execute(
                """
                INSERT INTO monitor_checks (monitor_id, checked_at, ok, status_code, latency_ms, error)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (monitor_id, checked_at, ok, status_code, latency_ms, error),
            )
            conn.execute(
                """
                INSERT INTO monitor_hourly (
                    monitor_id, hour_epoch, total_checks, up_checks, down_checks,
                    latency_sum_ms, latency_min_ms, latency_max_ms,
                    last_status_code, last_error, last_checked_at
                ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(monitor_id, hour_epoch) DO UPDATE SET
                    total_checks = total_checks + 1,
                    up_checks = up_checks + excluded.up_checks,
                    down_checks = down_checks + excluded.down_checks,
                    latency_sum_ms = latency_sum_ms + excluded.latency_sum_ms,
                    latency_min_ms = CASE
                        WHEN latency_min_ms IS NULL OR excluded.latency_min_ms < latency_min_ms
                        THEN excluded.latency_min_ms ELSE latency_min_ms END,
                    latency_max_ms = CASE
                        WHEN latency_max_ms IS NULL OR excluded.latency_max_ms > latency_max_ms
                        THEN excluded.latency_max_ms ELSE latency_max_ms END,
                    last_status_code = excluded.last_status_code,
                    last_error = CASE WHEN excluded.down_checks > 0 THEN excluded.last_error ELSE last_error END,
                    last_checked_at = CASE
                        WHEN excluded.last_checked_at >= last_checked_at
                        THEN excluded.last_checked_at ELSE last_checked_at END
                """,
                (
                    monitor_id, hour_epoch, up_inc, down_inc,
                    latency_ms, latency_ms, latency_ms,
                    status_code, error, checked_at,
                ),
            )
            conn.commit()

    def check_now(self, monitor_id):
        mon = self.get_monitor(monitor_id)
        if mon is None:
            return None, "Monitor not found.", 404
        result = perform_http_check(mon)
        self.record_check(monitor_id, result)
        with self._state_lock:
            self._next_check_at[monitor_id] = time.time() + max(
                MONITOR_MIN_INTERVAL, int(mon["interval_seconds"])
            )
        return {
            "checked_at": result["checked_at"],
            "ok": bool(result["ok"]),
            "status_code": result["status_code"],
            "latency_ms": result["latency_ms"],
            "error": result["error"],
        }, None, 200

    def _run_one(self, mon):
        monitor_id = mon["id"]
        try:
            result = perform_http_check(mon)
            self.record_check(monitor_id, result)
        except Exception as exc:
            log(f"WARNING: monitor check failed for {monitor_id}: {exc}")
        finally:
            with self._state_lock:
                self._in_flight.discard(monitor_id)
                self._next_check_at[monitor_id] = time.time() + max(
                    MONITOR_MIN_INTERVAL, int(mon["interval_seconds"])
                )

    def _prune_old_data(self):
        now = int(time.time())
        raw_cutoff = now - MONITOR_RAW_RETENTION_DAYS * 86400
        hourly_cutoff = now - MONITOR_HOURLY_RETENTION_DAYS * 86400
        with self._db_lock:
            conn = self._db()
            conn.execute("DELETE FROM monitor_checks WHERE checked_at < ?", (raw_cutoff,))
            conn.execute("DELETE FROM monitor_hourly WHERE hour_epoch < ?", (hourly_cutoff,))
            conn.commit()

    def run_forever(self):
        while True:
            try:
                now = time.time()
                if now - self._last_prune_at > 3600:
                    self._prune_old_data()
                    self._last_prune_at = now
                with self._db_lock:
                    rows = self._db().execute(
                        "SELECT * FROM monitors WHERE enabled = 1"
                    ).fetchall()
                due = []
                with self._state_lock:
                    for row in rows:
                        mid = row["id"]
                        if mid in self._in_flight:
                            continue
                        next_at = self._next_check_at.get(mid, 0)
                        if next_at <= now:
                            self._in_flight.add(mid)
                            due.append(dict(row))
                for mon in due:
                    self._pool.submit(self._run_one, mon)
            except Exception as exc:
                log(f"WARNING: monitor scheduler error: {exc}")
            self._wake.wait(1.0)
            self._wake.clear()

    def query_status(self, start=None, end=None, bucket_seconds=None, public_only=False):
        now = int(time.time())
        now_hour = (now // 3600) * 3600
        if start is None or end is None:
            end_ts = now_hour + 3600
            start_ts = end_ts - 24 * 3600
        else:
            start_ts = (int(start) // 3600) * 3600
            end_ts = ((int(end) + 3599) // 3600) * 3600
            if end_ts <= start_ts:
                end_ts = start_ts + 24 * 3600
            max_span = MONITOR_MAX_WINDOW_DAYS * 86400
            if end_ts - start_ts > max_span:
                start_ts = end_ts - max_span

        span = end_ts - start_ts
        if bucket_seconds in (3600, 21600, 86400):
            bsec = bucket_seconds
        elif span <= 72 * 3600:
            bsec = 3600
        elif span <= 14 * 86400:
            bsec = 21600
        else:
            bsec = 86400
        # Keep bucket count bounded (max 96 bars per monitor).
        while (span + bsec - 1) // bsec > 96:
            if bsec < 21600:
                bsec = 21600
            elif bsec < 86400:
                bsec = 86400
            else:
                start_ts = end_ts - 96 * 86400
                span = end_ts - start_ts
                break

        bucket_count = max(1, (end_ts - start_ts + bsec - 1) // bsec)
        settings = self.get_settings()

        with self._db_lock:
            conn = self._db()
            if public_only:
                m_rows = conn.execute(
                    "SELECT * FROM monitors WHERE is_public = 1 "
                    "ORDER BY group_name COLLATE NOCASE, name COLLATE NOCASE"
                ).fetchall()
            else:
                m_rows = conn.execute(
                    "SELECT * FROM monitors "
                    "ORDER BY group_name COLLATE NOCASE, name COLLATE NOCASE"
                ).fetchall()

            ids = [r["id"] for r in m_rows]
            hourly_by_mon = {mid: [] for mid in ids}
            latest_by_mon = {}
            checks_by_mon = {mid: [] for mid in ids}
            incidents = []

            if ids:
                placeholders = ",".join("?" for _ in ids)
                h_rows = conn.execute(
                    f"SELECT * FROM monitor_hourly "
                    f"WHERE monitor_id IN ({placeholders}) AND hour_epoch >= ? AND hour_epoch < ? "
                    f"ORDER BY hour_epoch ASC",
                    (*ids, start_ts, end_ts),
                ).fetchall()
                for hr in h_rows:
                    hourly_by_mon[hr["monitor_id"]].append(hr)

                l_rows = conn.execute(
                    f"""
                    SELECT monitor_id, checked_at, ok, status_code, latency_ms, error
                    FROM (
                        SELECT monitor_id, checked_at, ok, status_code, latency_ms, error,
                               ROW_NUMBER() OVER (
                                   PARTITION BY monitor_id ORDER BY checked_at DESC, id DESC
                               ) AS rn
                        FROM monitor_checks
                        WHERE monitor_id IN ({placeholders})
                    )
                    WHERE rn = 1
                    """,
                    ids,
                ).fetchall()
                for lr in l_rows:
                    latest_by_mon[lr["monitor_id"]] = lr

                c_rows = conn.execute(
                    f"SELECT monitor_id, checked_at, latency_ms FROM monitor_checks "
                    f"WHERE monitor_id IN ({placeholders}) AND checked_at >= ? AND checked_at < ? "
                    f"ORDER BY checked_at ASC",
                    (*ids, start_ts, end_ts),
                ).fetchall()
                for cr in c_rows:
                    checks_by_mon[cr["monitor_id"]].append((cr["checked_at"], cr["latency_ms"]))

                inc_rows = conn.execute(
                    f"SELECT c.monitor_id, m.name AS monitor_name, c.checked_at, "
                    f"c.status_code, c.latency_ms, c.error "
                    f"FROM monitor_checks c JOIN monitors m ON m.id = c.monitor_id "
                    f"WHERE c.monitor_id IN ({placeholders}) AND c.ok = 0 "
                    f"AND c.checked_at >= ? AND c.checked_at < ? "
                    f"ORDER BY c.checked_at DESC LIMIT 25",
                    (*ids, start_ts, end_ts),
                ).fetchall()
                for ir in inc_rows:
                    incidents.append(
                        {
                            "monitor_id": ir["monitor_id"],
                            "monitor_name": ir["monitor_name"],
                            "checked_at": ir["checked_at"],
                            "status_code": ir["status_code"],
                            "latency_ms": ir["latency_ms"],
                            "error": (
                                _sanitize_public_error(ir["error"], ir["status_code"])
                                if public_only
                                else ir["error"]
                            ),
                        }
                    )

        monitors_out = []
        up_count = down_count = paused_count = pending_count = public_count = 0
        sum_up_checks = sum_total_checks = 0
        sum_latency = sum_latency_n = 0

        for row in m_rows:
            mid = row["id"]
            if row["is_public"]:
                public_count += 1
            last = latest_by_mon.get(mid)
            if not row["enabled"]:
                status = "paused"
                paused_count += 1
            elif last is None:
                status = "pending"
                pending_count += 1
            elif last["ok"]:
                status = "up"
                up_count += 1
            else:
                status = "down"
                down_count += 1

            buckets = [
                {
                    "start": start_ts + i * bsec,
                    "end": min(end_ts, start_ts + (i + 1) * bsec),
                    "total": 0,
                    "up": 0,
                    "down": 0,
                    "lat_sum": 0,
                    "min_ms": None,
                    "max_ms": None,
                    "last_code": None,
                    "last_error": "",
                    "last_ts": 0,
                }
                for i in range(bucket_count)
            ]
            mon_total = mon_up = mon_down = mon_lat_sum = 0
            mon_min = mon_max = None

            for hr in hourly_by_mon.get(mid, []):
                idx = (hr["hour_epoch"] - start_ts) // bsec
                if idx < 0 or idx >= bucket_count:
                    continue
                b = buckets[idx]
                b["total"] += hr["total_checks"]
                b["up"] += hr["up_checks"]
                b["down"] += hr["down_checks"]
                b["lat_sum"] += hr["latency_sum_ms"]
                if hr["latency_min_ms"] is not None:
                    b["min_ms"] = (
                        hr["latency_min_ms"]
                        if b["min_ms"] is None
                        else min(b["min_ms"], hr["latency_min_ms"])
                    )
                if hr["latency_max_ms"] is not None:
                    b["max_ms"] = (
                        hr["latency_max_ms"]
                        if b["max_ms"] is None
                        else max(b["max_ms"], hr["latency_max_ms"])
                    )
                if hr["last_checked_at"] >= b["last_ts"]:
                    b["last_ts"] = hr["last_checked_at"]
                    b["last_code"] = hr["last_status_code"]
                if hr["down_checks"] > 0 and hr["last_error"]:
                    b["last_error"] = hr["last_error"]

                mon_total += hr["total_checks"]
                mon_up += hr["up_checks"]
                mon_down += hr["down_checks"]
                mon_lat_sum += hr["latency_sum_ms"]
                if hr["latency_min_ms"] is not None:
                    mon_min = hr["latency_min_ms"] if mon_min is None else min(mon_min, hr["latency_min_ms"])
                if hr["latency_max_ms"] is not None:
                    mon_max = hr["latency_max_ms"] if mon_max is None else max(mon_max, hr["latency_max_ms"])

            bars = []
            for b in buckets:
                tot = b["total"]
                if tot == 0:
                    b_status = "empty"
                    b_uptime = None
                    b_avg = None
                else:
                    b_uptime = round(100.0 * b["up"] / tot, 2)
                    b_avg = int(round(b["lat_sum"] / tot))
                    if b["down"] == 0:
                        b_status = "up"
                    elif b["up"] == 0:
                        b_status = "down"
                    else:
                        b_status = "degraded"
                bars.append(
                    {
                        "start": b["start"],
                        "end": b["end"],
                        "status": b_status,
                        "uptime_pct": b_uptime,
                        "total": tot,
                        "up": b["up"],
                        "down": b["down"],
                        "avg_ms": b_avg,
                        "min_ms": b["min_ms"],
                        "max_ms": b["max_ms"],
                        "last_code": b["last_code"],
                        "last_error": (
                            _sanitize_public_error(b["last_error"], b["last_code"])
                            if public_only
                            else b["last_error"]
                        ),
                    }
                )

            raw_pts = checks_by_mon.get(mid, [])
            if raw_pts:
                lat_points = [[t, int(round(v))] for t, v in _downsample(raw_pts, max_points=100)]
            else:
                # Fall back to hourly averages when raw checks were pruned for older dates.
                lat_points = [
                    [b["start"] + bsec // 2, b["avg_ms"]]
                    for b in bars
                    if b["avg_ms"] is not None
                ]

            uptime_pct = round(100.0 * mon_up / mon_total, 2) if mon_total else None
            avg_ms = int(round(mon_lat_sum / mon_total)) if mon_total else None
            sum_up_checks += mon_up
            sum_total_checks += mon_total
            if mon_total:
                sum_latency += mon_lat_sum
                sum_latency_n += mon_total

            last_check = None
            if last is not None:
                last_check = {
                    "checked_at": last["checked_at"],
                    "ok": bool(last["ok"]),
                    "status_code": last["status_code"],
                    "latency_ms": last["latency_ms"],
                    "error": (
                        _sanitize_public_error(last["error"], last["status_code"])
                        if public_only
                        else last["error"]
                    ),
                }

            if public_only:
                item = {
                    "id": mid,
                    "name": row["name"],
                    "group_name": row["group_name"],
                    "method": row["method"],
                    "interval_seconds": row["interval_seconds"],
                    "enabled": bool(row["enabled"]),
                    "status": status,
                    "last_check": last_check,
                    "uptime_pct": uptime_pct,
                    "total_checks": mon_total,
                    "up_checks": mon_up,
                    "down_checks": mon_down,
                    "avg_latency_ms": avg_ms,
                    "min_latency_ms": mon_min,
                    "max_latency_ms": mon_max,
                    "bars": bars,
                    "latency_points": lat_points,
                }
                if row["show_url_public"]:
                    item["url"] = row["url"]
            else:
                item = self._row_to_monitor(row)
                item.update(
                    {
                        "status": status,
                        "last_check": last_check,
                        "uptime_pct": uptime_pct,
                        "total_checks": mon_total,
                        "up_checks": mon_up,
                        "down_checks": mon_down,
                        "avg_latency_ms": avg_ms,
                        "min_latency_ms": mon_min,
                        "max_latency_ms": mon_max,
                        "bars": bars,
                        "latency_points": lat_points,
                    }
                )
            monitors_out.append(item)

        overall_uptime = (
            round(100.0 * sum_up_checks / sum_total_checks, 2) if sum_total_checks else None
        )
        overall_latency = int(round(sum_latency / sum_latency_n)) if sum_latency_n else None

        result = {
            "window": {
                "start": start_ts,
                "end": end_ts,
                "bucket_seconds": bsec,
                "buckets": bucket_count,
            },
            "summary": {
                "total": len(monitors_out),
                "up": up_count,
                "down": down_count,
                "paused": paused_count,
                "pending": pending_count,
                "public_count": public_count,
                "overall_uptime_pct": overall_uptime,
                "avg_latency_ms": overall_latency,
            },
            "monitors": monitors_out,
            "incidents": incidents,
            "updated_at": now,
        }
        if public_only:
            result["page"] = {
                "title": settings["public_title"],
                "description": settings["public_description"],
            }
        else:
            result["settings"] = settings
        return result


MONITORS = MonitorManager()


# ---------------------------------------------------------------------------
# Frontend (embedded)
# ---------------------------------------------------------------------------

LOGIN_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Oracle Panel - Sign in</title>
<link rel="icon" href="/favicon.ico" type="image/svg+xml">
<script>
(function(){try{var t=localStorage.getItem("panel-theme");
if(t!=="dark"&&t!=="light")t=matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light";
document.documentElement.dataset.theme=t;}catch(e){document.documentElement.dataset.theme="light";}})();
</script>
<style>
  :root{--bg:#f4f6f8;--card:#fff;--border:#e1e7ee;--text:#17233b;--muted:#8a94a6;
        --input:#fbfcfd;--btn:#17233b;--btn-hover:#24334f;
        --font-sans:-apple-system,BlinkMacSystemFont,"SF Pro Text","SF Pro Display","Helvetica Neue",system-ui,"Segoe UI",sans-serif;
        --font-display:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","Helvetica Neue",system-ui,"Segoe UI",sans-serif}
  [data-theme="dark"]{--bg:#0b0f14;--card:#10161f;--border:#1e2936;--text:#e8eef4;
        --muted:#7d8b9a;--input:#0e141c;--btn:#2f81f7;--btn-hover:#1f6feb}
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);
       color:var(--text);font-family:var(--font-sans);
       -webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}
  .card{background:var(--card);border:1px solid var(--border);border-radius:16px;padding:34px;
        width:min(360px,92vw);box-shadow:0 8px 30px rgba(23,35,59,.06)}
  .brand{display:flex;align-items:center;gap:11px;margin-bottom:22px}
  .logo{width:36px;height:36px;border-radius:10px;background:#17233b;color:#fff;
        display:grid;place-items:center;font-family:var(--font-display);font-weight:700;font-size:17px;position:relative}
  .logo::after{content:"";position:absolute;right:4px;bottom:4px;width:9px;height:9px;
        border-radius:3px;background:#5bc8d8}
  h1{font-family:var(--font-display);font-size:18px;margin:0;line-height:1.15;letter-spacing:-.015em}
  .brand p{color:var(--muted);font-size:12.5px;margin:2px 0 0}
  label{display:block;font-size:13px;color:var(--muted);margin-bottom:6px;font-weight:600}
  input{width:100%;font-family:inherit;background:var(--input);border:1px solid var(--border);border-radius:10px;
        color:var(--text);padding:11px 13px;font-size:15px}
  input:focus{outline:2px solid #bcd3f5;border-color:#3b82f6}
  button{width:100%;margin-top:16px;font-family:inherit;background:var(--btn);border:0;border-radius:10px;
         color:#fff;padding:12px;font-size:15px;font-weight:600;cursor:pointer}
  button:hover{background:var(--btn-hover)}
  .error{background:#fdecec;border:1px solid #f5c6c6;color:#b42318;border-radius:10px;
         padding:10px 12px;font-size:14px;margin-bottom:16px}
  .hint{color:var(--muted);font-size:12px;text-align:center;margin:16px 0 0}
</style></head><body>
<form class="card" method="post" action="/login">
  <div class="brand"><span class="logo">O</span>
    <span><h1>Oracle Panel</h1><p>server administration</p></span></div>
  __ERROR__
  <label for="password">Admin password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" autofocus required>
  <button type="submit">Sign in</button>
  <p class="hint">Access is restricted to your Tailscale network.</p>
</form>
</body></html>
"""

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Oracle Panel</title>
<link rel="icon" href="/favicon.ico" type="image/svg+xml">
<script>
(function(){try{var t=localStorage.getItem("panel-theme");
if(t!=="dark"&&t!=="light")t=matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light";
document.documentElement.dataset.theme=t;}catch(e){document.documentElement.dataset.theme="light";}})();
</script>
<style>
  :root{--bg:#f4f6f8;--main:#f7f9fb;--side:#fbfcfd;--card:#fff;--border:#e1e7ee;
        --border2:#e4e9ef;--text:#17233b;--muted:#8a94a6;--muted2:#5b6b7f;
        --navy:#17233b;--blue:#3b82f6;--cyan:#5bc8d8;--green:#1d9d4e;
        --green-bg:#e4f6e9;--amber:#d97706;--amber-bg:#fdf0dc;--red:#dc2626;
        --red-bg:#fdecec;--red-border:#f5bcbc;--red-btn:#dc2626;--orange:#f59e0b;--hover:#f0f3f7;--active:#eef2f7;
        --chip:#eef1f5;--strip:#f2f6fb;--track:#edf0f4;--line:#edf0f4;
        --input-border:#dde3ea;--tick-off:#e2f2e6;--info-bg:#e8f1fd;
        --font-sans:-apple-system,BlinkMacSystemFont,"SF Pro Text","SF Pro Display","Helvetica Neue",system-ui,"Segoe UI",sans-serif;
        --font-display:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","Helvetica Neue",system-ui,"Segoe UI",sans-serif}
  [data-theme="dark"]{--bg:#0b0f14;--main:#0b0f14;--side:#0e141c;--card:#10161f;
        --border:#1e2936;--border2:#1e2936;--text:#e8eef4;--muted:#7d8b9a;
        --muted2:#a7b4c2;--navy:#2f81f7;--green:#3fb950;--green-bg:#12351c;
        --amber:#e3a008;--amber-bg:#3a2f10;--red:#ff7b72;--red-bg:#3d1d1d;--red-border:#6e2c2c;--red-btn:#da3633;
        --hover:#161e29;--active:#1a2330;--chip:#1a2330;--strip:#121a24;
        --track:#1a2330;--line:#1c2634;--input-border:#26303d;--tick-off:#17301f;
        --info-bg:#12283f}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--text);
       font-family:var(--font-sans);font-size:14px;
       -webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}
  a{color:inherit;text-decoration:none}
  button{font-family:inherit;background:var(--card);border:1px solid var(--input-border);color:var(--text);
         border-radius:9px;padding:7px 13px;font-size:13px;font-weight:600;cursor:pointer}
  button:hover{border-color:var(--muted);background:var(--hover)}
  button.primary{background:var(--navy);border-color:var(--navy);color:#fff}
  button.primary:hover{filter:brightness(1.12)}
  button.danger{background:var(--red-bg);border-color:var(--red-border);color:var(--red)}
  button.danger:hover{background:var(--red-btn);border-color:var(--red-btn);color:#fff}
  button.danger-solid{background:var(--red-btn);border-color:var(--red-btn);color:#fff}
  button.danger-solid:hover{filter:brightness(1.08);background:var(--red-btn);border-color:var(--red-btn);color:#fff}
  button:disabled{opacity:.5;cursor:default}
  input,select,textarea{font-family:inherit;background:var(--card);border:1px solid var(--input-border);border-radius:9px;
        color:var(--text);padding:8px 12px;font-size:13.5px}
  input:focus,select:focus,textarea:focus{outline:2px solid #bcd3f5;border-color:var(--blue)}
  .layout{display:block;min-height:100vh}
  /* Sidebar */
  aside{position:fixed;top:0;left:0;bottom:0;width:224px;background:var(--side);
        border-right:1px solid var(--border2);padding:16px 12px 14px;
        display:flex;flex-direction:column;overflow-y:auto;overflow-x:hidden;z-index:20}
  .brand{display:flex;align-items:center;gap:10px;padding-bottom:14px;border-bottom:1px solid var(--border2);min-width:0}
  .logo{width:30px;height:30px;flex:0 0 30px;border-radius:8px;background:var(--navy);color:#fff;
        display:grid;place-items:center;font-family:var(--font-display);font-weight:700;font-size:15px;position:relative}
  .logo::after{content:"";position:absolute;right:3px;bottom:3px;width:7px;height:7px;
        border-radius:2.5px;background:var(--cyan)}
  .brand strong{font-family:var(--font-display);font-size:15.5px;letter-spacing:-.015em;
        white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .nav-label{color:var(--muted);font-size:10.5px;font-weight:700;letter-spacing:.08em;
        text-transform:uppercase;margin:14px 10px 6px}
  nav{display:flex;flex-direction:column;gap:2px}
  nav a{display:flex;align-items:center;gap:10px;color:var(--muted2);border-radius:9px;
        padding:7px 10px;font-size:13.5px;line-height:1.2;min-width:0}
  nav a svg{width:18px;height:18px;flex:0 0 18px;stroke:currentColor;fill:none;
        stroke-width:1.6;stroke-linecap:round;stroke-linejoin:round}
  nav a:hover{background:var(--hover);color:var(--text)}
  nav a.active{background:var(--active);color:var(--text);font-weight:600;
        box-shadow:inset 0 0 0 1px var(--border2)}
  nav a.active svg{stroke:var(--blue)}
  .side-spacer{flex:1;min-height:12px}
  .server-card{background:var(--card);border:1px solid var(--border);border-radius:12px;
        padding:12px;margin-top:10px;min-width:0}
  .server-head{display:flex;align-items:center;gap:7px;min-width:0}
  .server-head strong{font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
  .server-head .badge{margin-left:auto;flex-shrink:0}
  .server-rows{display:grid;gap:5px;margin-top:9px;font-size:12px}
  .server-rows .row{display:flex;align-items:baseline;gap:8px;min-width:0}
  .server-rows .k{color:var(--muted);white-space:nowrap;flex-shrink:0}
  .server-rows .v{margin-left:auto;font-weight:600;text-align:right;font-variant-numeric:tabular-nums;
        white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
  .idle-block{border-top:1px solid var(--line);margin-top:9px;padding-top:9px}
  .idle-head{display:flex;align-items:baseline;gap:8px;font-size:12px}
  .idle-head .k{color:var(--muted);white-space:nowrap}
  .idle-head .v{margin-left:auto;font-weight:700;font-variant-numeric:tabular-nums;white-space:nowrap}
  .idle-bar{height:5px;background:var(--track);border-radius:3px;margin-top:6px;overflow:hidden}
  .idle-bar i{display:block;height:100%;border-radius:3px;background:var(--orange);transition:width .5s}
  .idle-bar i.ok{background:#22c55e}
  .idle-note{color:var(--muted);font-size:11px;margin-top:5px;line-height:1.35}
  .signout{width:100%;margin-top:8px;padding:6px 12px;display:flex;align-items:center;justify-content:center;gap:7px}
  .signout svg{width:15px;height:15px;stroke:currentColor;fill:none;stroke-width:1.6;
        stroke-linecap:round;stroke-linejoin:round}
  .dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--green)}
  .dot.amber{background:var(--orange)}
  /* Main */
  main{margin-left:224px;min-width:0;min-height:100vh;padding:20px 24px 36px;background:var(--main)}
  .view{display:none;max-width:1180px;width:100%;margin:0 auto}
  .view.active{display:block}
  .page-head{display:flex;align-items:center;gap:12px;flex-wrap:wrap;min-height:36px}
  .page-head h2{font-size:15px;font-weight:600;margin:0;letter-spacing:-.01em}
  .page-head .spacer{flex:1}
  .conn-status{display:inline-flex;align-items:center;gap:8px;font-size:12.5px;
        color:var(--muted);white-space:nowrap}
  .conn-status .dot{flex:0 0 8px}
  .conn-status.fresh .dot{animation:conn-pulse 2.4s ease-in-out infinite}
  @keyframes conn-pulse{0%,100%{box-shadow:0 0 0 0 rgba(34,197,94,.35)}
        50%{box-shadow:0 0 0 4px rgba(34,197,94,0)}}
  @media (prefers-reduced-motion:reduce){.conn-status.fresh .dot,.skeleton{animation:none}}
  .conn-state{color:var(--text);font-weight:600}
  .conn-sep{width:1px;height:14px;background:var(--border);flex:0 0 1px}
  .conn-time{font-variant-numeric:tabular-nums;color:var(--muted2);font-weight:600}
  .hero-title{font-family:var(--font-display);font-size:24px;font-weight:700;letter-spacing:-.02em;margin:20px 0 4px}
  .hero-sub{color:var(--muted);font-size:13.5px;margin-bottom:18px;line-height:1.45}
  .grid{display:grid;gap:14px}
  .grid-2-1{grid-template-columns:minmax(0,2fr) minmax(0,1fr)}
  .grid-3{grid-template-columns:repeat(3,minmax(0,1fr))}
  .card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:16px 18px;
        display:flex;flex-direction:column;min-width:0}
  .card-head{display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-height:26px}
  .card-head strong{font-size:14.5px;font-weight:600;letter-spacing:-.01em}
  .card-head .spacer{flex:1}
  .card-spacer{flex:1;min-height:10px}
  .card-actions{padding-top:12px}
  .chip{background:var(--chip);color:var(--muted2);border-radius:6px;padding:3px 8px;
        font-size:12px;font-weight:500;font-variant-numeric:tabular-nums;white-space:nowrap}
  .badge{border-radius:6px;padding:2px 8px;font-size:11px;font-weight:700;letter-spacing:.02em;
         white-space:nowrap}
  .badge.good{background:var(--green-bg);color:var(--green)}
  .badge.warn{background:var(--amber-bg);color:var(--amber)}
  .badge.bad{background:var(--red-bg);color:var(--red)}
  .badge.neutral{background:var(--chip);color:var(--muted2)}
  .muted{color:var(--muted)} .small{font-size:12.5px}
  .mono{font-family:inherit;font-size:12.5px;font-variant-numeric:tabular-nums;letter-spacing:-.005em}
  .sw-dot{display:inline-block;width:8px;height:8px;border-radius:50%;flex:0 0 8px}
  /* Storage */
  .seg-meta{display:flex;align-items:baseline;justify-content:space-between;margin-top:12px;font-size:12.5px}
  .seg-meta strong{font-weight:600;color:var(--text)}
  .seg-meta span{color:var(--muted);font-variant-numeric:tabular-nums}
  .segbar{display:flex;height:18px;border-radius:6px;overflow:hidden;background:var(--track);margin-top:7px}
  .segbar span{display:block;height:100%}
  .legend{display:flex;gap:22px;flex-wrap:wrap;margin-top:12px;font-size:12.5px}
  .legend .sw{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px}
  .legend .amt{color:var(--muted);margin-left:15px}
  /* Memory metrics */
  .mem-nums{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;margin:10px 0 4px}
  .mem-metric{display:flex;flex-direction:column;gap:2px;min-width:0}
  .mem-metric .lab{display:inline-flex;align-items:center;gap:6px;color:var(--muted);font-size:12px}
  .mem-metric .val{font-family:var(--font-display);font-size:20px;font-weight:700;
        letter-spacing:-.02em;font-variant-numeric:tabular-nums;line-height:1.15;
        white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .kv-compact{border-top:1px solid var(--line);padding-top:10px;display:grid;
        grid-template-columns:repeat(2,minmax(0,1fr));gap:7px 16px;font-size:12.5px}
  .kv-compact .kv-cell{display:flex;flex-direction:column;gap:1px;min-width:0}
  .kv-compact .k{color:var(--muted);font-size:11.5px}
  .kv-compact .v{font-weight:600;color:var(--text);font-variant-numeric:tabular-nums;
        white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  canvas.chart{width:100%;max-width:100%;height:92px;display:block}
  .chart-axis{display:flex;color:var(--muted);font-size:11px}
  .chart-axis .spacer{flex:1}
  /* Unified Row 2 hero metric row */
  .metric-row{display:flex;align-items:center;gap:12px;min-height:42px;margin:10px 0 4px;min-width:0}
  .cpu-big{font-family:var(--font-display);font-size:30px;font-weight:700;letter-spacing:-.025em;
        line-height:1;font-variant-numeric:tabular-nums;flex-shrink:0}
  .ticks{display:flex;gap:2.5px;flex:1;min-width:0}
  .ticks i{flex:1;height:24px;border-radius:2px;background:var(--tick-off)}
  .ticks i.on{background:#22c55e}
  .ticks i.on.hot{background:var(--orange)}
  .net-pair{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;width:100%;min-width:0}
  .net-item{display:flex;flex-direction:column;gap:2px;min-width:0}
  .net-item .lab{display:inline-flex;align-items:center;gap:5px;color:var(--muted);
        font-size:11.5px;font-weight:600}
  .net-item .val{font-family:var(--font-display);font-size:16.5px;font-weight:700;
        letter-spacing:-.015em;font-variant-numeric:tabular-nums;line-height:1.15;
        white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .kv{border-top:1px solid var(--line);padding-top:10px;display:grid;gap:6px;font-size:12.5px}
  .kv .row{display:flex;align-items:baseline;gap:10px;min-width:0}
  .kv .k{color:var(--muted);white-space:nowrap;flex-shrink:0}
  .kv .v{margin-left:auto;font-weight:600;text-align:right;font-variant-numeric:tabular-nums;
        min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  /* Container list */
  .clist{display:grid;gap:11px;margin-top:14px}
  .crow{display:flex;align-items:center;gap:10px;min-width:0}
  .cicon{width:32px;height:32px;flex:0 0 32px;border-radius:8px;display:grid;
         place-items:center;font-weight:700;font-size:12px}
  .crow .meta{min-width:0;flex:1}
  .crow .meta strong{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .crow .meta .sub{color:var(--muted);font-size:12.5px;white-space:nowrap;overflow:hidden;
        text-overflow:ellipsis;font-variant-numeric:tabular-nums}
  .state{font-size:12.5px;font-weight:600;white-space:nowrap}
  .state.healthy,.state.running{color:var(--green)}
  .state.unhealthy,.state.exited,.state.dead{color:var(--red)}
  .state.starting,.state.created,.state.paused{color:var(--amber)}
  /* Projects summary */
  .plist{display:grid;gap:0;margin-top:8px}
  .prow{display:flex;flex-direction:column;gap:8px;padding:12px 0;border-bottom:1px solid var(--line)}
  .prow:first-child{padding-top:4px}
  .prow:last-child{border-bottom:0;padding-bottom:2px}
  .prow-top{display:flex;align-items:center;gap:11px;min-width:0}
  .prow-top .meta{min-width:0;flex:1}
  .prow-top .meta strong{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .prow-top .meta .sub{display:block;color:var(--muted);font-size:12px;white-space:nowrap;
        overflow:hidden;text-overflow:ellipsis}
  .prow-sub{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding-left:43px}
  .prow-sub .svc{display:flex;gap:5px;flex-wrap:wrap}
  .prow-sub .last{color:var(--muted);font-size:12px;margin-left:auto;font-variant-numeric:tabular-nums}
  /* Tables / full lists */
  .toolbar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:18px 0 14px}
  .toolbar .spacer{flex:1}
  .toolbar input[type=search]{min-width:min(280px,80vw)}
  .full-card{background:var(--card);border:1px solid var(--border);border-radius:14px;overflow:hidden}
  .full-row{display:flex;align-items:center;gap:12px;padding:14px 18px;border-bottom:1px solid var(--line);flex-wrap:wrap}
  .full-row:last-child{border-bottom:0}
  .full-row .meta{min-width:170px;flex:1}
  .full-row .meta strong{display:block}
  .full-row .meta .sub{color:var(--muted);font-size:12.5px}
  .container-row{display:flex;flex-direction:column;gap:14px;padding:16px 18px;border-bottom:1px solid var(--line)}
  .container-row:last-child{border-bottom:0}
  .container-top{display:flex;align-items:center;gap:12px;min-width:0}
  .container-top .meta{min-width:0;flex:1}
  .container-name-line{display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0}
  .container-name-line strong{font-size:14.5px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .container-top .meta .sub{display:block;color:var(--muted);font-size:12.5px;margin-top:2px;
        white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .container-top .actions{flex-shrink:0;justify-content:flex-end}
  .container-metrics{display:grid;grid-template-columns:minmax(78px,.55fr) minmax(200px,1.45fr) minmax(135px,.9fr) minmax(150px,1.15fr);
        gap:12px 18px;padding:10px 14px;margin-left:44px;background:var(--strip);
        border:1px solid var(--line);border-radius:10px}
  .cm-cell{display:flex;flex-direction:column;gap:2px;min-width:0}
  .cm-cell .k{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
  .cm-cell .v{font-size:13px;font-weight:600;color:var(--text);font-variant-numeric:tabular-nums;
        line-height:1.35;word-break:break-word}
  .container-charts{padding-left:44px}
  .container-charts .mini-charts{display:grid;grid-template-columns:repeat(2,minmax(0,240px));gap:18px}
  .container-charts .mini-chart{width:auto}
  .project-row{display:grid;grid-template-columns:32px minmax(0,1.15fr) minmax(0,1.25fr) auto;
        gap:14px;align-items:center;padding:15px 18px;border-bottom:1px solid var(--line)}
  .project-row:last-child{border-bottom:0}
  .project-row .meta{min-width:0}
  .project-name-line{display:flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0}
  .project-row .meta strong,.project-row .meta .sub{display:block;white-space:nowrap;
        overflow:hidden;text-overflow:ellipsis}
  .project-row .meta .sub{color:var(--muted);font-size:12.5px;margin-top:2px}
  .tag-chip{background:var(--chip);color:var(--muted2);border-radius:5px;padding:1px 6px;
        font-size:10.5px;font-weight:600;letter-spacing:.02em;white-space:nowrap}
  .project-row .pinfo{display:flex;flex-direction:column;gap:5px;min-width:0}
  .project-row .svc{display:flex;gap:5px;flex-wrap:wrap}
  .project-row .actions{justify-content:flex-end}
  .stat-cols{display:flex;gap:20px;font-size:13px;color:var(--muted2);font-variant-numeric:tabular-nums}
  .stat-cols strong{color:var(--text)}
  .actions{display:flex;gap:7px;flex-wrap:wrap}
  .empty{color:var(--muted);padding:26px 18px;text-align:center;background:var(--card);
         border:1px solid var(--border);border-radius:14px}
  .error-box{background:var(--red-bg);border:1px solid var(--red);color:var(--red);
        border-radius:12px;padding:14px 16px;margin-bottom:14px}
  /* Deployments */
  .timeline{display:grid;gap:0}
  .trow{display:flex;gap:14px;padding:13px 18px;border-bottom:1px solid var(--line);align-items:center;flex-wrap:wrap}
  .trow:last-child{border-bottom:0}
  .trow .when{color:var(--muted);font-size:12.5px;min-width:140px;font-variant-numeric:tabular-nums}
  .trow .what{flex:1;min-width:200px}
  .trow .badge{margin-left:auto}
  .running-banner{background:var(--info-bg);border:1px solid var(--blue);color:var(--blue);border-radius:12px;
        padding:13px 16px;margin-bottom:14px;font-size:13.5px}
  /* Logs & custom dropdowns */
  .log-term{background:#10161f;color:#d6e2ee;border-radius:14px;padding:16px;
        font-family:var(--font-sans);font-size:12.5px;font-variant-numeric:tabular-nums;
        line-height:1.6;white-space:pre-wrap;word-break:break-word;
        height:min(62vh,640px);overflow:auto}
  .cselect{position:relative;display:inline-block;max-width:100%}
  .cselect-btn{display:inline-flex;align-items:center;gap:9px;min-height:36px;
        padding:6px 11px 6px 12px;border-radius:10px;background:var(--card);
        border:1px solid var(--input-border);color:var(--text);font-size:13.5px;
        font-weight:500;cursor:pointer;text-align:left;max-width:100%;
        font-variant-numeric:tabular-nums;transition:border-color .15s,background .15s}
  .cselect-btn:hover{border-color:var(--muted);background:var(--hover)}
  .cselect.open .cselect-btn{border-color:var(--blue);box-shadow:0 0 0 3px rgba(59,130,246,.14);background:var(--card)}
  .cselect-btn:disabled{opacity:.5;cursor:default}
  .cselect-label{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;flex:1}
  .cselect-meta{color:var(--muted);font-size:12px;font-weight:500;white-space:nowrap}
  .cselect-chev{width:15px;height:15px;flex:0 0 15px;color:var(--muted);stroke:currentColor;
        fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;
        transition:transform .16s ease}
  .cselect.open .cselect-chev{transform:rotate(180deg);color:var(--text)}
  .cselect-menu{position:absolute;top:calc(100% + 6px);left:0;min-width:100%;width:max-content;
        max-width:min(360px,calc(100vw - 32px));max-height:290px;overflow-y:auto;
        background:var(--card);border:1px solid var(--border);border-radius:12px;
        padding:5px;box-shadow:0 12px 32px rgba(23,35,59,.14);z-index:35;display:none}
  [data-theme="dark"] .cselect-menu{box-shadow:0 14px 36px rgba(0,0,0,.46)}
  .cselect.open .cselect-menu{display:block}
  .cselect-opt{width:100%;display:flex;align-items:center;gap:9px;padding:8px 10px;
        border:0;border-radius:8px;background:transparent;color:var(--text);
        font-size:13px;font-weight:500;text-align:left;cursor:pointer;
        font-variant-numeric:tabular-nums}
  .cselect-opt:hover{background:var(--hover);border:0}
  .cselect-opt.selected{background:var(--active);font-weight:600}
  .cselect-opt-main{display:flex;flex-direction:column;gap:1px;min-width:0;flex:1}
  .cselect-opt-title{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .cselect-opt-sub{font-size:11.5px;font-weight:400;color:var(--muted);
        white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .cselect-check{width:15px;height:15px;flex:0 0 15px;color:var(--blue);stroke:currentColor;
        fill:none;stroke-width:2.1;stroke-linecap:round;stroke-linejoin:round}
  .sdot{width:8px;height:8px;border-radius:50%;flex:0 0 8px;display:inline-block}
  .sdot.good{background:var(--green)}
  .sdot.warn{background:var(--amber)}
  .sdot.bad{background:var(--red)}
  .cselect-container .cselect-btn{min-width:230px}
  .cselect-tail .cselect-btn{min-width:146px}
  .toggle{display:inline-flex;align-items:center;gap:8px;font-size:13px;font-weight:500;
        color:var(--muted2);cursor:pointer;user-select:none;padding:4px 2px}
  .toggle input{position:absolute;opacity:0;width:1px;height:1px;pointer-events:none}
  .switch-track{width:34px;height:20px;border-radius:999px;background:var(--track);
        border:1px solid var(--input-border);position:relative;flex:0 0 34px;
        transition:background .16s,border-color .16s}
  .switch-track::after{content:"";position:absolute;top:2px;left:2px;width:14px;height:14px;
        border-radius:50%;background:var(--card);box-shadow:0 1px 3px rgba(23,35,59,.2);
        transition:transform .16s ease}
  .toggle input:checked + .switch-track{background:var(--blue);border-color:var(--blue)}
  .toggle input:checked + .switch-track::after{transform:translateX(14px);background:#fff}
  .toggle input:focus-visible + .switch-track{outline:2px solid #bcd3f5;outline-offset:2px}
  /* Settings */
  .settings-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;margin-top:18px;align-items:stretch}
  /* Modal + toast */
  .modal-backdrop{position:fixed;inset:0;background:rgba(23,35,59,.45);display:none;
        align-items:center;justify-content:center;padding:20px;z-index:30}
  .modal-backdrop.open{display:flex}
  .modal{background:var(--card);border-radius:16px;width:min(920px,100%);max-height:86vh;
        display:flex;flex-direction:column;overflow:hidden}
  .modal-head{display:flex;align-items:center;gap:12px;padding:16px 20px;border-bottom:1px solid var(--line)}
  .modal-head strong{font-size:15px}
  .modal pre{margin:0;padding:18px 20px;overflow:auto;background:#10161f;color:#d6e2ee;
        font-family:var(--font-sans);font-size:12.5px;font-variant-numeric:tabular-nums;line-height:1.6;
        white-space:pre-wrap;word-break:break-word;min-height:200px}
  #toast{position:fixed;bottom:20px;right:20px;background:#17233b;color:#fff;
        border-radius:11px;padding:12px 16px;display:none;max-width:min(440px,90vw);z-index:40;
        box-shadow:0 10px 30px rgba(23,35,59,.25);font-size:13.5px}
  #toast.error{background:#b42318}
  .skeleton{border-radius:14px;background:var(--track);animation:skel-pulse 1.5s ease-in-out infinite;min-height:120px}
  @keyframes skel-pulse{0%,100%{opacity:1}50%{opacity:.52}}
  .theme-toggle{display:flex;gap:4px;margin-top:10px;background:var(--chip);border-radius:10px;padding:3px}
  .theme-toggle button{flex:1;padding:6px 0;font-size:12.5px;border:0;background:transparent;
        display:flex;align-items:center;justify-content:center;gap:6px}
  .theme-toggle button svg{width:15px;height:15px;stroke:currentColor;fill:none;stroke-width:1.6;
        stroke-linecap:round;stroke-linejoin:round}
  .theme-toggle button.on{background:var(--card);box-shadow:0 1px 4px rgba(23,35,59,.10)}
  .theme-toggle button.on{font-weight:700;color:var(--text)}
  .detail-rows{margin-top:0}
  /* Time-series charts (v2.1) */
  .range-switch{display:inline-flex;background:var(--chip);border-radius:9px;padding:3px;gap:2px}
  .range-switch button{border:0;background:transparent;padding:5px 12px;border-radius:7px;
        font-size:12.5px;color:var(--muted2)}
  .range-switch button.on{background:var(--card);color:var(--text);font-weight:700;
        box-shadow:0 1px 4px rgba(23,35,59,.10)}
  .chart-wrap{position:relative;margin-top:6px;min-width:0}
  canvas.ts{width:100%;max-width:100%;height:100px;display:block;cursor:crosshair}
  canvas.ts.compact{height:92px}
  canvas.ts.mini{height:54px}
  .chart-cap{display:flex;gap:10px;flex-wrap:wrap;color:var(--muted);font-size:12px;
        margin-top:6px;font-variant-numeric:tabular-nums}
  .chart-cap strong{color:var(--text);font-weight:600}
  .chart-cap .peak{color:var(--amber);font-weight:700}
  .chart-legend{display:flex;gap:14px;font-size:12px;color:var(--muted2);margin-top:6px}
  .chart-legend .sw{display:inline-block;width:14px;height:3px;border-radius:2px;
        vertical-align:middle;margin-right:6px}
  #chart-tip{position:fixed;pointer-events:none;background:#17233b;color:#fff;border-radius:8px;
        padding:6px 10px;font-size:12px;font-variant-numeric:tabular-nums;display:none;z-index:50;
        white-space:nowrap;box-shadow:0 6px 20px rgba(23,35,59,.28)}
  [data-theme="dark"] #chart-tip{background:#e8eef4;color:#17233b}
  .mini-charts{display:flex;gap:18px;flex-wrap:wrap}
  .mini-chart{width:190px;max-width:100%}
  .mini-chart .cap{color:var(--muted);font-size:11.5px;margin-top:4px;font-variant-numeric:tabular-nums}
  .mini-chart .cap strong{color:var(--text)}
  /* Balanced dashboard grid (v2.3.1): aligned 12-column rows, zero horizontal overflow */
  .dash-grid{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:14px;align-items:stretch}
  .dash-grid .card{min-width:0}
  .span-storage{grid-column:span 7}
  .span-memory{grid-column:span 5}
  .span-third{grid-column:span 4}
  .span-half{grid-column:span 6}
  .span-full{grid-column:span 12}
  /* API Monitoring (v2.5) */
  .mon-summary{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:16px 0 14px}
  .mon-stat{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:14px 16px;
        display:flex;flex-direction:column;gap:4px;min-width:0}
  .mon-stat .k{font-size:12px;color:var(--muted);font-weight:600}
  .mon-stat .v{font-family:var(--font-display);font-size:24px;font-weight:700;letter-spacing:-.02em;
        font-variant-numeric:tabular-nums;line-height:1.15}
  .mon-stat .sub{font-size:12px;color:var(--muted2);font-variant-numeric:tabular-nums}
  .mon-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;align-items:stretch}
  .uptime-ticks{display:flex;gap:2.5px;flex:1 1 0;min-width:0;max-width:100%;padding:2px 0;align-items:center}
  .uptime-ticks.dense{gap:1.5px}
  .uptime-ticks i{display:block;flex:1 1 0;min-width:0;height:24px;padding:0;margin:0;border:0;
        border-radius:2px;background:var(--track);cursor:pointer;transition:transform .1s ease,opacity .1s ease}
  .uptime-ticks i:hover{transform:scaleY(1.14);opacity:.9}
  .uptime-ticks i.bar-up{background:#22c55e}
  .uptime-ticks i.bar-degraded{background:var(--orange)}
  .uptime-ticks i.bar-down{background:var(--red)}
  .uptime-ticks i.bar-empty{background:var(--track)}
  .uptime-axis{display:flex;align-items:center;justify-content:space-between;color:var(--muted);
        font-size:11px;margin-top:4px;font-variant-numeric:tabular-nums}
  .day-picker{display:inline-flex;align-items:center;gap:2px;background:var(--card);
        border:1px solid var(--input-border);border-radius:9px;padding:2px 4px}
  .day-picker button{border:0;background:transparent;padding:4px 8px;min-height:28px;
        font-size:13px;border-radius:6px;line-height:1}
  .day-picker button:hover:not(:disabled){background:var(--hover)}
  .day-picker input[type=date]{border:0;background:transparent;padding:4px 6px;font-size:13px;
        font-variant-numeric:tabular-nums;min-height:28px;color:var(--text)}
  .day-picker input[type=date]:focus{outline:none}
  .mon-dash-list{display:grid;gap:10px;margin-top:12px}
  .mon-dash-row{padding:11px 14px;border:1px solid var(--line);border-radius:11px;
        background:var(--strip);display:flex;flex-direction:column;gap:6px}
  .mon-dash-head{display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0}
  .mon-dash-head strong{font-size:13.5px;font-weight:600;white-space:nowrap;overflow:hidden;
        text-overflow:ellipsis}
  .mon-dash-url{color:var(--muted);font-size:12px;white-space:nowrap;overflow:hidden;
        text-overflow:ellipsis;max-width:340px}
  .mon-dash-row .metric-row{margin:2px 0 0;min-height:28px}
  .mon-dash-row .cpu-big{font-size:21px;min-width:74px}
  .mon-card-actions{display:flex;gap:7px;flex-wrap:wrap;align-items:center;padding-top:12px;
        border-top:1px solid var(--line);margin-top:10px}
  .mon-card-actions button{padding:5px 11px;font-size:12.5px}
  .mon-card-actions .spacer{flex:1}
  .mon-err{color:var(--red)}
  .toggle-list{display:grid;gap:8px}
  .toggle-row{display:flex;align-items:center;justify-content:space-between;gap:12px;
        padding:9px 12px;border:1px solid var(--line);border-radius:10px;background:var(--side)}
  .toggle-row .tl-meta{display:flex;flex-direction:column;gap:2px;min-width:0}
  .toggle-row .tl-title{font-size:13px;font-weight:600;color:var(--text)}
  .toggle-row .tl-sub{font-size:11.5px;color:var(--muted);line-height:1.35}
  .mon-filter-bar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:14px 0}
  .mon-filter-bar .spacer{flex:1}
  .mon-filter-bar input[type=search]{min-width:min(240px,80vw)}
  .inc-card{margin-top:16px}
  .pub-url-box{display:flex;align-items:center;gap:8px;background:var(--strip);
        border:1px solid var(--line);border-radius:10px;padding:9px 12px}
  .pub-url-box code{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
        font-family:inherit;font-size:13px;font-weight:600;color:var(--text);font-variant-numeric:tabular-nums}
  /* Compact 2-column Storage breakdown */
  .breakdown-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px 20px;margin-top:14px}
  .bitem{display:flex;align-items:center;gap:8px;font-size:12.5px;min-width:0}
  .bitem .sw{width:9px;height:9px;border-radius:2.5px;flex:0 0 9px}
  .bitem .blab{color:var(--muted2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;flex:1}
  .bitem .bamt{font-weight:600;color:var(--text);font-variant-numeric:tabular-nums;white-space:nowrap}
  .bitem .bpct{color:var(--muted);font-weight:500;font-variant-numeric:tabular-nums;
        white-space:nowrap;min-width:36px;text-align:right}
  .vol-strip{border-top:1px solid var(--line);padding-top:10px}
  .vol-strip-head{font-size:11px;color:var(--muted);font-weight:700;letter-spacing:.06em;
        text-transform:uppercase;margin-bottom:6px}
  .vol-pills{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}
  .vol-pill{background:var(--strip);border:1px solid var(--line);border-radius:8px;
        padding:6px 9px;display:flex;align-items:baseline;gap:8px;font-size:12px;min-width:0}
  .vol-pill .vn{font-weight:500;color:var(--text);white-space:nowrap;overflow:hidden;
        text-overflow:ellipsis;min-width:0;flex:1}
  .vol-pill .vs{font-weight:600;color:var(--muted2);font-variant-numeric:tabular-nums;white-space:nowrap}
  /* Confirmation modal (v2.3) */
  .confirm-backdrop{position:fixed;inset:0;background:rgba(23,35,59,.5);display:none;
        align-items:center;justify-content:center;padding:20px;z-index:60}
  .confirm-backdrop.open{display:flex}
  .confirm{background:var(--card);color:var(--text);border:1px solid var(--border);
        border-radius:16px;width:min(480px,100%);padding:22px;
        box-shadow:0 18px 50px rgba(23,35,59,.28)}
  .confirm h3{margin:0 0 6px;font-size:16px}
  .confirm .target{font-weight:700}
  .confirm p{color:var(--muted2);font-size:13.5px;line-height:1.55;margin:8px 0}
  .confirm .cmd{background:var(--strip);border:1px solid var(--line);border-radius:10px;
        padding:11px 13px;font-family:inherit;font-size:13px;font-weight:500;
        font-variant-numeric:tabular-nums;word-break:break-word;margin:12px 0}
  .confirm .warn{background:var(--amber-bg);color:var(--amber);border-radius:10px;
        padding:10px 13px;font-size:13px;line-height:1.5;margin:12px 0}
  .confirm .btns{display:flex;gap:10px;justify-content:flex-end;margin-top:18px}
  .confirm .btns button{min-height:40px;padding:9px 18px}
  button.confirm-danger{background:var(--red-btn);border-color:var(--red-btn);color:#fff}
  button.confirm-danger:hover{filter:brightness(1.08);background:var(--red-btn);color:#fff}
  /* Project create & compose editor modal (v2.4) */
  .sheet-backdrop{position:fixed;inset:0;background:rgba(23,35,59,.5);display:none;
        align-items:center;justify-content:center;padding:20px;z-index:55}
  .sheet-backdrop.open{display:flex}
  .sheet{background:var(--card);color:var(--text);border:1px solid var(--border);
        border-radius:16px;width:min(680px,100%);max-height:88vh;display:flex;
        flex-direction:column;overflow:hidden;box-shadow:0 18px 50px rgba(23,35,59,.26)}
  .sheet-head{display:flex;align-items:center;gap:12px;padding:16px 20px;border-bottom:1px solid var(--line)}
  .sheet-head strong{font-size:15.5px;font-weight:600}
  .sheet-head .sub{color:var(--muted);font-size:12.5px;margin-top:2px;font-variant-numeric:tabular-nums}
  .sheet-body{padding:18px 20px;overflow-y:auto;display:flex;flex-direction:column;gap:14px}
  .sheet-foot{display:flex;align-items:center;gap:10px;justify-content:flex-end;
        padding:14px 20px;border-top:1px solid var(--line);background:var(--side);flex-wrap:wrap}
  .sheet-tabs{display:inline-flex;background:var(--chip);border-radius:10px;padding:3px;gap:3px;align-self:flex-start}
  .sheet-tabs button{border:0;background:transparent;padding:6px 14px;border-radius:7px;
        font-size:13px;color:var(--muted2);font-weight:600}
  .sheet-tabs button.on{background:var(--card);color:var(--text);box-shadow:0 1px 4px rgba(23,35,59,.10)}
  .field-row{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
  .field{display:flex;flex-direction:column;gap:5px;min-width:0}
  .field label{font-size:12.5px;font-weight:600;color:var(--muted2)}
  .field .hint{font-size:11.5px;color:var(--muted);line-height:1.45;font-variant-numeric:tabular-nums}
  textarea.editor{width:100%;min-height:230px;resize:vertical;line-height:1.55;
        font-size:13px;font-variant-numeric:tabular-nums;background:var(--strip);
        tab-size:2;white-space:pre;overflow-wrap:normal;overflow-x:auto}
  textarea.editor.env-input{min-height:92px}
  details.env-box{border:1px solid var(--line);border-radius:10px;padding:10px 13px;background:var(--side)}
  details.env-box summary{cursor:pointer;font-size:12.5px;font-weight:600;color:var(--muted2);
        list-style:none;display:flex;align-items:center;justify-content:space-between;gap:8px}
  details.env-box summary::-webkit-details-marker{display:none}
  details.env-box .env-inner{display:flex;flex-direction:column;gap:8px;margin-top:10px}
  .sheet-error{background:var(--red-bg);border:1px solid var(--red-border);color:var(--red);
        border-radius:10px;padding:10px 12px;font-size:13px;line-height:1.45;display:none}
  .sheet-error.open{display:block}
  .sheet-note{background:var(--strip);border:1px solid var(--line);border-radius:10px;
        padding:10px 12px;font-size:12.5px;color:var(--muted2);line-height:1.5}
  @media(max-width:1180px){
    .container-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}
    .project-row{grid-template-columns:32px minmax(0,1fr) auto}
    .project-row .pinfo{grid-column:2 / -1}
    .project-row .actions{grid-column:2 / -1;justify-content:flex-start}
  }
  @media(max-width:1024px){
    /* Tablet & narrow desktop: switch to fixed bottom nav so main has full width */
    aside{position:fixed;left:0;right:0;bottom:0;top:auto;width:100%;height:auto;
          padding:6px 8px calc(6px + env(safe-area-inset-bottom));
          border-right:0;border-top:1px solid var(--border2);z-index:45;
          background:var(--side);overflow:visible}
    .brand,.nav-label,.server-card,.theme-toggle,.signout-form,.side-spacer{display:none}
    nav{flex-direction:row;gap:4px}
    nav a{flex:1;flex-direction:column;gap:3px;padding:7px 4px;font-size:11px;
          min-height:52px;justify-content:center;border-radius:10px;text-align:center}
    nav a svg{width:20px;height:20px;flex:0 0 20px}
    main{margin-left:0;padding:18px 18px calc(88px + env(safe-area-inset-bottom))}
    .span-storage,.span-memory{grid-column:span 6}
    .vol-pills{grid-template-columns:1fr}
    .grid-3{grid-template-columns:repeat(2,minmax(0,1fr))}.grid-2-1{grid-template-columns:1fr}
  }
  @media(max-width:860px){
    .span-storage,.span-memory,.span-third,.span-half,.span-full{grid-column:span 12}
    .mon-grid{grid-template-columns:1fr}
    .mon-summary{grid-template-columns:repeat(2,minmax(0,1fr))}
    .vol-pills{grid-template-columns:repeat(3,minmax(0,1fr))}
  }
  @media(max-width:768px){
    main{padding:16px 14px calc(88px + env(safe-area-inset-bottom))}
    .hero-title{font-size:20px;margin-top:14px}
    .hero-sub{font-size:13px}
    .grid-3,.settings-grid{grid-template-columns:1fr}
    .card{padding:15px}
    button{min-height:44px;padding:10px 15px}
    input,select{min-height:44px;font-size:16px}
    .range-switch button{min-height:36px}
    .theme-toggle button{min-height:40px}
    .toolbar{gap:8px}
    .toolbar input[type=search]{min-width:0;flex:1}
    .toolbar select{flex:1;min-width:0}
    .cselect{flex:1 1 180px;min-width:0}
    .cselect-container .cselect-btn,.cselect-tail .cselect-btn{min-width:0;width:100%;min-height:44px}
    .cselect-menu{min-width:100%;width:100%;max-width:none}
    .full-row{flex-direction:column;align-items:stretch;gap:9px;padding:14px 16px}
    .full-row .meta{min-width:0}
    .container-row,.project-row{padding:14px 16px}
    .container-top{flex-wrap:wrap}
    .container-top .actions{width:100%}
    .container-metrics{margin-left:0;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px 14px;padding:10px 12px}
    .container-charts{padding-left:0}
    .container-charts .mini-charts{grid-template-columns:1fr;gap:12px}
    .project-row{grid-template-columns:32px minmax(0,1fr);gap:10px}
    .project-row .pinfo,.project-row .actions{grid-column:1 / -1}
    .stat-cols{flex-wrap:wrap;gap:8px 16px}
    .actions{display:flex;gap:8px}
    .actions button{flex:1}
    .prow-sub{padding-left:0}
    .prow-sub .last{margin-left:0;flex-basis:100%}
    .mini-charts{flex-direction:column;gap:12px}
    .mini-chart{width:100%}
    canvas.ts{height:98px}
    canvas.ts.mini{height:60px}
    .log-term{white-space:pre;word-break:normal;overflow:auto;height:56vh;font-size:12px}
    .trow{flex-direction:column;align-items:flex-start;gap:4px}
    .trow .when{min-width:0}
    .trow .badge{margin-left:0}
    .modal-backdrop{padding:0;align-items:flex-end}
    .modal{width:100%;max-height:92vh;border-radius:16px 16px 0 0}
    .confirm-backdrop{padding:0;align-items:flex-end}
    .confirm{width:100%;border-radius:16px 16px 0 0;
          padding:20px 18px calc(18px + env(safe-area-inset-bottom))}
    .confirm .btns button{flex:1;min-height:48px}
    .sheet-backdrop{padding:0;align-items:flex-end}
    .sheet{width:100%;max-height:92vh;border-radius:16px 16px 0 0}
    .sheet-foot{padding:12px 16px calc(12px + env(safe-area-inset-bottom))}
    .sheet-foot button{flex:1;min-height:44px}
    .field-row{grid-template-columns:1fr}
    .day-picker{flex:1;justify-content:space-between}
    .day-picker input[type=date]{min-height:36px;font-size:14px}
    .uptime-ticks{gap:2px}
    .uptime-ticks.dense{gap:1px}
    .mon-card-actions button{min-height:38px;padding:6px 11px}
    #toast{left:14px;right:14px;bottom:calc(84px + env(safe-area-inset-bottom));max-width:none}
    .conn-status{font-size:12px}
    .mem-nums{gap:12px}
    .cpu-big{font-size:28px}
    .vol-pills{grid-template-columns:1fr}
  }
  @media(max-width:520px){
    .breakdown-grid{grid-template-columns:1fr}
    .kv-compact{grid-template-columns:1fr}
  }
  @media(max-width:480px){
    main{padding-left:12px;padding-right:12px}
    .page-head{gap:8px}
    .page-head h2{font-size:14px}
    .conn-sep{display:none}
    .legend{gap:12px}
    .kv .row{flex-wrap:wrap}
    nav a{font-size:10px}
    .hero-title{font-size:19px}
  }
  html,body{overflow-x:clip}
</style></head><body>
<div class="layout">
<aside>
  <div class="brand"><span class="logo">O</span><strong>Oracle Panel</strong></div>
  <div class="nav-label">Menu</div>
  <nav id="main-nav">
    <a href="#/dashboard" data-route="dashboard"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3.5" y="3.5" width="7" height="7" rx="2"/><rect x="13.5" y="3.5" width="7" height="7" rx="2"/><rect x="3.5" y="13.5" width="7" height="7" rx="2"/><rect x="13.5" y="13.5" width="7" height="7" rx="2"/></svg>Dashboard</a>
    <a href="#/containers" data-route="containers"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.5 20 7.5v9l-8 4-8-4v-9l8-4Z"/><path d="M4 7.5l8 4 8-4"/><path d="M12 11.5v9"/></svg>Containers</a>
    <a href="#/projects" data-route="projects"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3.5 7.5a2 2 0 0 1 2-2h4l2 2.5h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2v-10.5Z"/></svg>Projects</a>
    <a href="#/monitors" data-route="monitors"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3.5 12h4l2.2-6 4.6 12 2.2-6h4"/></svg>Monitors</a>
    <a href="#/deployments" data-route="deployments"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8.5"/><path d="M12 16.5v-9"/><path d="m8.2 11.2 3.8-3.8 3.8 3.8"/></svg>Deployments</a>
    <a href="#/logs" data-route="logs"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M8.5 6.5h11M8.5 12h11M8.5 17.5h11"/><circle cx="4.8" cy="6.5" r="1" fill="currentColor" stroke="none"/><circle cx="4.8" cy="12" r="1" fill="currentColor" stroke="none"/><circle cx="4.8" cy="17.5" r="1" fill="currentColor" stroke="none"/></svg>Logs</a>
    <a href="#/settings" data-route="settings"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3.2"/><path d="M12 3.8v2.6M12 17.6v2.6M3.8 12h2.6M17.6 12h2.6M6.2 6.2l1.8 1.8M16 16l1.8 1.8M17.8 6.2 16 8M8 16l-1.8 1.8"/></svg>Settings</a>
  </nav>
  <div class="side-spacer"></div>
  <div class="server-card">
    <div class="server-head"><span class="dot" id="side-dot"></span>
      <strong id="side-host">Server</strong><span class="badge good">Online</span></div>
    <div class="server-rows">
      <div class="row"><span class="k">CPU / RAM</span><span class="v" id="side-specs">Loading</span></div>
      <div class="row"><span class="k">System</span><span class="v" id="side-os">Loading</span></div>
      <div class="row"><span class="k">Address</span><span class="v mono" id="side-addr"></span></div>
      <div class="row"><span class="k">Uptime</span><span class="v" id="side-uptime"></span></div>
    </div>
    <div class="idle-block">
      <div class="idle-head"><span class="k">Idle watch, memory</span>
        <span class="v" id="side-idle-value"></span></div>
      <div class="idle-bar"><i id="side-idle-bar" style="width:0%"></i></div>
      <div class="idle-note" id="side-idle-note"></div>
    </div>
  </div>
  <div class="theme-toggle" role="group" aria-label="Theme">
    <button id="theme-light" data-theme-set="light"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6l1.4 1.4M17 17l1.4 1.4M18.4 5.6 17 7M7 17l-1.4 1.4"/></svg>Light</button>
    <button id="theme-dark" data-theme-set="dark"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5Z"/></svg>Dark</button>
  </div>
  <form class="signout-form" method="post" action="/logout">
    <input type="hidden" name="csrf" value="__CSRF__">
    <button class="signout" type="submit"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M14 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3"/><path d="M10 8l-4 4 4 4M6 12h11"/></svg>Sign out</button>
  </form>
</aside>
<main>
  <section class="view" id="view-dashboard"></section>
  <section class="view" id="view-containers"></section>
  <section class="view" id="view-projects"></section>
  <section class="view" id="view-monitors"></section>
  <section class="view" id="view-deployments"></section>
  <section class="view" id="view-logs"></section>
  <section class="view" id="view-settings"></section>
</main>
</div>
<div class="modal-backdrop" id="modal-backdrop">
  <div class="modal">
    <div class="modal-head"><strong id="modal-title"></strong>
      <span style="flex:1"></span><button id="modal-close">Close</button></div>
    <pre id="modal-body">Loading…</pre>
  </div>
</div>
<div class="confirm-backdrop" id="confirm-backdrop">
  <div class="confirm" role="alertdialog" aria-modal="true"
       aria-labelledby="confirm-title" aria-describedby="confirm-text">
    <h3 id="confirm-title"></h3>
    <p id="confirm-text"></p>
    <div class="cmd" id="confirm-cmd"></div>
    <div class="warn" id="confirm-warn"></div>
    <div class="btns">
      <button id="confirm-cancel" type="button">Cancel</button>
      <button id="confirm-ok" type="button" class="primary">Confirm</button>
    </div>
  </div>
</div>
<div class="sheet-backdrop" id="sheet-backdrop">
  <div class="sheet" role="dialog" aria-modal="true" aria-labelledby="sheet-title">
    <div class="sheet-head">
      <div style="min-width:0;flex:1">
        <strong id="sheet-title"></strong>
        <div class="sub" id="sheet-sub"></div>
      </div>
      <button id="sheet-close" type="button">Close</button>
    </div>
    <div class="sheet-body" id="sheet-body"></div>
    <div class="sheet-foot" id="sheet-foot"></div>
  </div>
</div>
<div id="toast"></div>
<div id="chart-tip"></div>
<script>
const CSRF = "__CSRF__";
const ROUTES = ["dashboard","containers","projects","monitors","deployments","logs","settings"];
const TITLES = {dashboard:"Dashboard",containers:"Containers",projects:"Projects",
                monitors:"API Monitors",deployments:"Deployments",logs:"Logs",settings:"Settings"};
let route = "dashboard";
let cache = {host:null, containers:null, projects:null, storage:null,
             deployments:null, settings:null, history:null, monitors:null};
let historyRange = 900;  // seconds; full 1h series cached, sliced locally
try{ const r=Number(localStorage.getItem("panel-range"));
     if([300,900,3600].includes(r)) historyRange=r; }catch(e){}
function todayIsoLocal(){
  const d=new Date();
  return d.getFullYear()+"-"+String(d.getMonth()+1).padStart(2,"0")+"-"+String(d.getDate()).padStart(2,"0");
}
function shiftIsoDate(iso,deltaDays){
  const parts=String(iso||todayIsoLocal()).split("-").map(Number);
  const d=new Date(parts[0],(parts[1]||1)-1,(parts[2]||1)+deltaDays);
  return d.getFullYear()+"-"+String(d.getMonth()+1).padStart(2,"0")+"-"+String(d.getDate()).padStart(2,"0");
}
function localMidnightEpoch(iso){
  const parts=String(iso||todayIsoLocal()).split("-").map(Number);
  return Math.floor(new Date(parts[0],(parts[1]||1)-1,parts[2]||1,0,0,0,0).getTime()/1000);
}
function fmtShortDate(iso){
  const parts=String(iso||todayIsoLocal()).split("-").map(Number);
  const d=new Date(parts[0],(parts[1]||1)-1,parts[2]||1);
  return d.toLocaleDateString([],{day:"numeric",month:"short",year:"numeric"});
}
let monitorFilter={mode:"24h",date:todayIsoLocal(),query:"",status:"all"};
try{
  const savedMode=localStorage.getItem("panel-mon-mode");
  if(["24h","today","yesterday","3d","7d","30d"].includes(savedMode)) monitorFilter.mode=savedMode;
}catch(e){}
function computeMonitorWindow(){
  const nowSec=Math.floor(Date.now()/1000);
  const nowHour=Math.floor(nowSec/3600)*3600;
  const today=todayIsoLocal();
  const m=monitorFilter.mode;
  if(m==="today"){
    const s=localMidnightEpoch(today);
    return {start:s,end:s+86400,bucket:3600,left:"00:00",mid:"Today · Hourly",right:"23:00",date:today};
  }
  if(m==="yesterday"){
    const y=shiftIsoDate(today,-1), s=localMidnightEpoch(y);
    return {start:s,end:s+86400,bucket:3600,left:"00:00",mid:"Yesterday · Hourly",right:"23:00",date:y};
  }
  if(m==="date"){
    const iso=monitorFilter.date||today, s=localMidnightEpoch(iso);
    return {start:s,end:s+86400,bucket:3600,left:"00:00",mid:fmtShortDate(iso)+" · Hourly",right:"23:00",date:iso};
  }
  if(m==="3d"){
    const e=nowHour+3600;
    return {start:e-72*3600,end:e,bucket:3600,left:"72h ago",mid:"Hourly · 3 days",right:"Now",date:today};
  }
  if(m==="7d"){
    const e=nowHour+3600;
    return {start:e-7*86400,end:e,bucket:21600,left:"7d ago",mid:"6h blocks · 7 days",right:"Now",date:today};
  }
  if(m==="30d"){
    const e=localMidnightEpoch(today)+86400;
    return {start:e-30*86400,end:e,bucket:86400,left:"30d ago",mid:"Daily · 30 days",right:"Today",date:today};
  }
  const e=nowHour+3600;
  return {start:e-24*3600,end:e,bucket:3600,left:"24h ago",mid:"Hourly · 24h",right:"Now",date:today};
}
function monitorsEndpoint(){
  const w=computeMonitorWindow();
  return "/api/monitors?start="+w.start+"&end="+w.end+"&bucket="+w.bucket;
}
function fmtUptimePct(v){
  if(v===null||v===undefined) return "--";
  const n=Number(v);
  if(n>=100) return "100%";
  if(n<=0) return "0%";
  return n.toFixed(n>=99?2:1)+"%";
}
function fmtBarWindow(bar,bucketSec){
  const a=new Date(bar.start*1000), b=new Date(bar.end*1000);
  if(bucketSec>=86400)
    return a.toLocaleDateString([],{day:"numeric",month:"short",year:"numeric"});
  const t1=a.toLocaleTimeString([],{hour:"2-digit",minute:"2-digit",hour12:false});
  const t2=b.toLocaleTimeString([],{hour:"2-digit",minute:"2-digit",hour12:false});
  const day=a.toLocaleDateString([],{day:"numeric",month:"short"});
  return t1+" - "+t2+" · "+day;
}
function monitorStatusBadge(m){
  if(m.status==="up") return '<span class="badge good">UP</span>';
  if(m.status==="down") return '<span class="badge bad">DOWN</span>';
  if(m.status==="paused") return '<span class="badge neutral">PAUSED</span>';
  return '<span class="badge warn">PENDING</span>';
}
function monitorTone(m){
  return m.status==="up"?"good":m.status==="down"?"bad":"warn";
}
function renderUptimeBarsHtml(m){
  const bars=m.bars||[];
  const cls="uptime-ticks"+(bars.length>36?" dense":"");
  return '<span class="'+cls+'">'+bars.map((b,idx)=>
    '<i class="bar-'+esc(b.status)+'" data-bar-mon="'+esc(m.id)+'" data-bar-idx="'+idx+'"></i>'
  ).join("")+'</span>';
}
let loadErrors = {};   // key -> last fetch error message
let loadSettled = {};  // key -> true once first attempt finished (ok or error)
let containerFilter = "";
let logSelection = {id:"", name:"", tail:200, auto:false, text:"", error:""};
let refreshTimer = null;

function esc(value){
  return String(value ?? "").replace(/[&<>"']/g, c =>
    ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function fmtBytes(bytes){
  if(!bytes) return "0 B";
  const units=["B","KiB","MiB","GiB","TiB"]; let i=0, n=Number(bytes);
  while(n>=1024 && i<units.length-1){n/=1024;i++;}
  return (n>=100?n.toFixed(0):n.toFixed(1))+" "+units[i];
}
function fmtGB(bytes){ return (Number(bytes||0)/1e9).toFixed(1)+" GB"; }
function fmtUptime(seconds){
  seconds=Number(seconds||0);
  const d=Math.floor(seconds/86400), h=Math.floor(seconds%86400/3600),
        m=Math.floor(seconds%3600/60);
  if(d) return d+"d "+h+"h";
  if(h) return h+"h "+m+"m";
  return m+"m";
}
function fmtWhen(ts){
  const d=new Date(ts); if(isNaN(d)) return String(ts||"");
  return d.toLocaleString([], {day:"2-digit",month:"short",hour:"2-digit",minute:"2-digit"});
}
async function fetchWithTimeout(path,options,timeoutMs){
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),timeoutMs||4000);
  try{
    return await fetch(path,Object.assign({},options||{},{signal:controller.signal}));
  }catch(error){
    if(error&&error.name==="AbortError")
      throw new Error("Request timed out: "+path);
    throw error;
  }finally{ clearTimeout(timer); }
}
async function api(path){
  const r=await fetchWithTimeout(path,{},4000);
  if(r.status===401){location.href="/";throw new Error("Session expired");}
  if(!r.ok) throw new Error("HTTP "+r.status);
  return r.json();
}
async function post(path){
  const r=await fetchWithTimeout(path,{method:"POST",headers:{"X-CSRF-Token":CSRF}},40000);
  const data=await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(data.error||("HTTP "+r.status));
  return data;
}
async function postJson(path,payload){
  const r=await fetchWithTimeout(path,{
    method:"POST",
    headers:{"X-CSRF-Token":CSRF,"Content-Type":"application/json"},
    body:JSON.stringify(payload||{})
  },40000);
  if(r.status===401){location.href="/";throw new Error("Session expired");}
  const data=await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(data.error||("HTTP "+r.status));
  return data;
}
let toastTimer=null;
function toast(message,isError){
  const el=document.getElementById("toast");
  el.textContent=message; el.className=isError?"error":""; el.style.display="block";
  clearTimeout(toastTimer);
  toastTimer=setTimeout(()=>{el.style.display="none";},4200);
}
function applyThemeButtons(){
  const t=document.documentElement.dataset.theme||"light";
  document.querySelectorAll("[data-theme-set]").forEach(b=>
    b.classList.toggle("on",b.dataset.themeSet===t));
}
document.querySelectorAll("[data-theme-set]").forEach(b=>
  b.addEventListener("click",()=>{
    document.documentElement.dataset.theme=b.dataset.themeSet;
    try{localStorage.setItem("panel-theme",b.dataset.themeSet);}catch(e){}
    applyThemeButtons();
    renderRoute();
  }));
applyThemeButtons();
function serviceIcon(name,image){
  const key=(name+" "+image).toLowerCase();
  if(key.includes("postgres")) return {t:"Pg",bg:"#e8f1fd",fg:"#2563eb"};
  if(key.includes("mysql")||key.includes("maria")) return {t:"My",bg:"#fdf3e0",fg:"#d97706"};
  if(key.includes("redis")) return {t:"Re",bg:"#fdecec",fg:"#dc2626"};
  if(key.includes("mongo")) return {t:"Mo",bg:"#e4f6e9",fg:"#1d9d4e"};
  if(key.includes("nginx")||key.includes("caddy")) return {t:"Ng",bg:"#e4f6e9",fg:"#15803d"};
  const clean=(name||"?").replace(/[^a-zA-Z0-9]/g,"");
  return {t:(clean.slice(0,2)||"?").replace(/^./,c=>c.toUpperCase()),
          bg:"#eef2f7",fg:"#5b6b7f"};
}
function stateLabel(c){ return c.health || c.state || "unknown"; }
function stateBadge(c){
  const s=stateLabel(c);
  const cls=(s==="healthy"||s==="running")?"good":
            (s==="unhealthy"||s==="exited"||s==="dead")?"bad":"warn";
  return '<span class="badge '+cls+'">'+esc(s.toUpperCase())+"</span>";
}
let lastDataAt=0;  // epoch ms of the last successful API fetch
function fmtClock24(epochMs){
  const d=new Date(epochMs), pad=n=>String(n).padStart(2,"0");
  return pad(d.getHours())+":"+pad(d.getMinutes())+":"+pad(d.getSeconds());
}
function connState(){
  if(loadErrors.host) return {cls:"delayed",label:"Reconnecting"};
  if(!lastDataAt) return {cls:"delayed",label:"Connecting"};
  if(Date.now()-lastDataAt>20000) return {cls:"delayed",label:"Data delayed"};
  return {cls:"fresh",label:"Connected"};
}
function statusHtml(){
  const st=connState();
  const time=lastDataAt?fmtClock24(lastDataAt):"--:--:--";
  return '<span class="conn-status '+st.cls+'" id="conn-status" role="status">'+
    '<span class="dot'+(st.cls==="fresh"?"":" amber")+'"></span>'+
    '<span class="conn-state">'+st.label+'</span>'+
    '<span class="conn-sep"></span>'+
    '<span>Last updated <span class="conn-time">'+time+'</span></span></span>';
}
function pageHead(title,extra){
  return '<div class="page-head"><h2>'+esc(title)+'</h2><span class="spacer"></span>'+
         statusHtml()+(extra||"")+"</div>";
}
function markUpdated(){
  const el=document.getElementById("conn-status");
  if(el) el.outerHTML=statusHtml();
}

/* ---------------- Time-series charts ----------------
   Series come from /api/history (full 1h cached in JS); the range
   selector slices locally, so switching range never waits. */
function slicePoints(points){
  if(!points||!points.length) return [];
  const cutoff=Date.now()/1000-historyRange;
  return points.filter(p=>p[0]>=cutoff);
}
function seriesStats(points){
  if(!points.length) return null;
  let min=Infinity,max=-Infinity,sum=0,peakTime=points[0][0];
  points.forEach(p=>{ if(p[1]<min)min=p[1]; if(p[1]>max){max=p[1];peakTime=p[0];} sum+=p[1]; });
  return {min:min,avg:sum/points.length,peak:max,peakTime:peakTime};
}
function fmtClock(epoch){
  return new Date(epoch*1000).toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"});
}
const chartRegistry={};
function drawChart(id,seriesList,fmt){
  const canvas=document.getElementById(id);
  if(!canvas) return;
  const dpr=window.devicePixelRatio||1;
  const w=canvas.clientWidth||300, h=canvas.clientHeight||118;
  canvas.width=w*dpr; canvas.height=h*dpr;
  const ctx=canvas.getContext("2d"); ctx.scale(dpr,dpr);
  const dark=document.documentElement.dataset.theme==="dark";
  const padL=4,padR=4,padT=10,padB=4;
  const all=seriesList.flatMap(s=>s.points);
  chartRegistry[id]={seriesList:seriesList,fmt:fmt,geom:{w:w,h:h,padL:padL,padR:padR,padT:padT,padB:padB}};
  ctx.clearRect(0,0,w,h);
  ctx.strokeStyle=dark?"#1c2634":"#edf0f4"; ctx.lineWidth=1;
  [0.25,0.55,0.85].forEach(f=>{ctx.beginPath();ctx.moveTo(0,h*f);ctx.lineTo(w,h*f);ctx.stroke();});
  if(all.length<2){
    ctx.fillStyle=dark?"#7d8b9a":"#8a94a6";
    ctx.font='12px -apple-system,BlinkMacSystemFont,"SF Pro Text",system-ui,sans-serif';
    ctx.fillText("Collecting data…",padL+4,h/2);
    return;
  }
  const t0=Math.min(...all.map(p=>p[0])), t1=Math.max(...all.map(p=>p[0]));
  let vmax=Math.max(...all.map(p=>p[1]));
  vmax=vmax>0?vmax*1.15:1;
  const X=t=>padL+(w-padL-padR)*(t1>t0?(t-t0)/(t1-t0):0.5);
  const Y=v=>h-padB-(h-padT-padB)*Math.min(1,v/vmax);
  chartRegistry[id].scale={t0:t0,t1:t1,vmax:vmax};
  seriesList.forEach(s=>{
    if(s.points.length<2) return;
    // flat tinted area fill
    ctx.beginPath();
    s.points.forEach((p,i)=>{ const x=X(p[0]),y=Y(p[1]); i?ctx.lineTo(x,y):ctx.moveTo(x,y); });
    ctx.lineTo(X(s.points[s.points.length-1][0]),h-padB);
    ctx.lineTo(X(s.points[0][0]),h-padB); ctx.closePath();
    ctx.fillStyle=s.color+(dark?"1c":"14"); ctx.fill();
    // line
    ctx.beginPath();
    s.points.forEach((p,i)=>{ const x=X(p[0]),y=Y(p[1]); i?ctx.lineTo(x,y):ctx.moveTo(x,y); });
    ctx.strokeStyle=s.color; ctx.lineWidth=2; ctx.lineJoin="round"; ctx.stroke();
    // peak marker
    const st=seriesStats(s.points);
    if(st){
      const px=X(st.peakTime), py=Y(st.peak);
      ctx.beginPath(); ctx.arc(px,py,4,0,Math.PI*2);
      ctx.fillStyle=s.color; ctx.fill();
      ctx.lineWidth=2; ctx.strokeStyle=dark?"#10161f":"#fff"; ctx.stroke();
    }
  });
  canvas.onmousemove=event=>{
    const reg=chartRegistry[id]; if(!reg||!reg.scale) return;
    const rect=canvas.getBoundingClientRect();
    const mx=event.clientX-rect.left;
    const {w,padL,padR}=reg.geom, {t0,t1}=reg.scale;
    const t=t0+(t1-t0)*Math.max(0,Math.min(1,(mx-padL)/(w-padL-padR)));
    const lines=reg.seriesList.map(s=>{
      let best=null,bd=Infinity;
      s.points.forEach(p=>{const d=Math.abs(p[0]-t); if(d<bd){bd=d;best=p;}});
      return best?esc(s.label)+" <strong>"+esc(reg.fmt(best[1]))+"</strong>":null;
    }).filter(Boolean);
    const tip=document.getElementById("chart-tip");
    tip.innerHTML=fmtClock(t)+"<br>"+lines.join("<br>");
    tip.style.display="block";
    tip.style.left=Math.min(window.innerWidth-170,event.clientX+14)+"px";
    tip.style.top=(event.clientY+14)+"px";
  };
  canvas.onmouseleave=()=>{document.getElementById("chart-tip").style.display="none";};
}
function chartCaption(points,fmt){
  const st=seriesStats(points);
  if(!st) return '<div class="chart-cap"><span>Collecting data…</span></div>';
  return '<div class="chart-cap"><span>Min <strong>'+esc(fmt(st.min))+"</strong></span>"+
    '<span>Avg <strong>'+esc(fmt(st.avg))+"</strong></span>"+
    '<span>Peak <span class="peak">'+esc(fmt(st.peak))+"</span> · "+fmtClock(st.peakTime)+"</span></div>";
}
function hostSeries(key){
  return cache.history?slicePoints((cache.history.host[key]||{}).points||[]):[];
}
function rangeSwitch(){
  return '<span class="range-switch" role="group" aria-label="Chart range">'+
    [[300,"5m"],[900,"15m"],[3600,"1h"]].map(([v,label])=>
      '<button data-range="'+v+'" class="'+(historyRange===v?"on":"")+'">'+label+"</button>").join("")+
    "</span>";
}

/* ---------------- Dashboard ---------------- */
function renderDashboard(){
  const el=document.getElementById("view-dashboard");
  const host=cache.host, cur=host?host.current:null;
  const containers=cache.containers?cache.containers.containers:[];
  const projects=cache.projects?cache.projects.projects:[];
  if(!cur){
    if(loadSettled.host){
      el.innerHTML=pageHead("Dashboard Overview")+
        '<div class="error-box" style="margin-top:18px">Could not load host metrics'+
        (loadErrors.host?": "+esc(loadErrors.host):"")+
        '. Retrying automatically every few seconds.</div>';
    }else{
      el.innerHTML=pageHead("Dashboard Overview")+
        '<div class="dash-grid" style="margin-top:18px"><div class="skeleton span-storage"></div>'+
        '<div class="skeleton span-memory"></div><div class="skeleton span-third"></div>'+
        '<div class="skeleton span-third"></div><div class="skeleton span-third"></div></div>';
    }
    return;
  }

  const st=cache.storage;
  let storageCard="";
  if(st){
    const total=st.disk_total, used=st.disk_used, free=Math.max(0,total-used);
    const usedPct=total?(100*used/total).toFixed(1):"0";
    let segments, breakdown, volStrip="";
    if(st.docker){
      const images=st.docker.images, volumes=st.docker.volumes;
      const other=Math.max(0,used-images-volumes-st.docker.containers_rw-st.docker.build_cache);
      const parts=[
        {label:"System & other",bytes:other,color:"#3b82f6"},
        {label:"Docker images ("+(st.docker.images_count||0)+")",bytes:images,color:"#5bc8d8"},
        {label:"Volumes ("+(st.docker.volumes_count||0)+")",bytes:volumes,color:"#a78bfa"},
        {label:"Container layers ("+(st.docker.containers_count||0)+")",bytes:st.docker.containers_rw||0,color:"#f59e0b"},
        {label:"Build cache ("+(st.docker.build_cache_count||0)+")",bytes:st.docker.build_cache||0,color:"#f472b6"},
        {label:"Free space",bytes:free,color:"#c9d4e0"}];
      segments=parts.map(p=>'<span style="width:'+(total?100*p.bytes/total:0).toFixed(2)+'%;background:'+p.color+'"></span>').join("");
      breakdown=parts.map(p=>'<div class="bitem"><span class="sw" style="background:'+p.color+'"></span>'+
        '<span class="blab" title="'+esc(p.label)+'">'+esc(p.label)+'</span>'+
        '<span class="bamt">'+fmtGB(p.bytes)+'</span>'+
        '<span class="bpct">'+(total?(100*p.bytes/total).toFixed(1):"0")+'%</span></div>').join("");
      const largest=(st.docker.largest_volumes||[]).filter(v=>v.size>0).slice(0,3);
      if(largest.length)
        volStrip='<div class="card-spacer"></div><div class="vol-strip"><div class="vol-strip-head">Largest volumes</div>'+
          '<div class="vol-pills">'+largest.map(v=>'<div class="vol-pill"><span class="vn" title="'+esc(v.name)+'">'+
          esc(v.name)+'</span><span class="vs">'+fmtBytes(v.size)+'</span></div>').join("")+'</div></div>';
    }else{
      const parts=[
        {label:"Used",bytes:used,color:"#3b82f6"},
        {label:"Free space",bytes:free,color:"#c9d4e0"}];
      segments=parts.map(p=>'<span style="width:'+(total?100*p.bytes/total:0).toFixed(2)+'%;background:'+p.color+'"></span>').join("");
      breakdown=parts.map(p=>'<div class="bitem"><span class="sw" style="background:'+p.color+'"></span>'+
        '<span class="blab">'+esc(p.label)+'</span>'+
        '<span class="bamt">'+fmtGB(p.bytes)+'</span>'+
        '<span class="bpct">'+(total?(100*p.bytes/total).toFixed(1):"0")+'%</span></div>').join("")+
        '<div class="muted small" style="grid-column:1 / -1">Docker breakdown unavailable</div>';
    }
    storageCard='<div class="card span-storage"><div class="card-head"><strong>Storage &amp; Volumes</strong>'+
      '<span class="spacer"></span><span class="chip">'+fmtGB(used)+' / '+fmtGB(total)+'</span>'+
      '<span class="chip">'+fmtGB(free)+' free</span></div>'+
      '<div class="seg-meta"><strong>Boot volume</strong><span>'+usedPct+'% used</span></div>'+
      '<div class="segbar">'+segments+'</div>'+
      '<div class="breakdown-grid">'+breakdown+'</div>'+volStrip+
      '</div>';
  }

  if(!storageCard)
    storageCard='<div class="card span-storage"><div class="card-head"><strong>Storage &amp; Volumes</strong></div>'+
      '<div class="skeleton" style="margin-top:14px;min-height:150px"></div></div>';
  const memBadge=cur.mem_pct<20?'<span class="badge warn">LOW USE</span>':
                 cur.mem_pct<75?'<span class="badge good">MODERATE</span>':
                 '<span class="badge bad">HIGH</span>';
  const memoryCard='<div class="card span-memory"><div class="card-head"><strong>Memory &amp; Swap</strong>'+
    '<span class="spacer"></span>'+memBadge+"</div>"+
    '<div class="mem-nums"><div class="mem-metric"><span class="lab"><span class="sw-dot" style="background:#f59e0b"></span>RAM Used</span>'+
    '<span class="val">'+fmtBytes(cur.mem_used)+'</span></div>'+
    '<div class="mem-metric"><span class="lab"><span class="sw-dot" style="background:#fbbf24"></span>Swap Used</span>'+
    '<span class="val">'+fmtBytes(cur.swap_used)+'</span></div></div>'+
    '<div class="chart-wrap"><canvas class="ts compact" id="chart-memory"></canvas></div>'+
    chartCaption(hostSeries("memory"),v=>v.toFixed(1)+"%")+
    '<div class="chart-legend"><span><span class="sw" style="background:#f59e0b"></span>RAM %</span>'+
    '<span><span class="sw" style="background:#fbbf24"></span>Swap %</span></div>'+
    '<div class="card-spacer"></div>'+
    '<div class="kv-compact">'+
    '<div class="kv-cell"><span class="k">Used / Total</span><span class="v">'+fmtBytes(cur.mem_used)+' / '+fmtBytes(cur.mem_total)+' ('+cur.mem_pct+'%)</span></div>'+
    '<div class="kv-cell"><span class="k">Available</span><span class="v">'+fmtBytes(cur.mem_available||0)+'</span></div>'+
    '<div class="kv-cell"><span class="k">Cached / Buffers</span><span class="v">'+fmtBytes(cur.mem_cached||0)+' / '+fmtBytes(cur.mem_buffers||0)+'</span></div>'+
    '<div class="kv-cell"><span class="k">Swap</span><span class="v">'+fmtBytes(cur.swap_used)+' / '+fmtBytes(cur.swap_total)+'</span></div>'+
    "</div></div>";

  const cpuBadge=cur.cpu_pct<70?'<span class="badge good">GOOD</span>':
                 cur.cpu_pct<90?'<span class="badge warn">BUSY</span>':
                 '<span class="badge bad">HOT</span>';
  const ticksOn=Math.round(cur.cpu_pct/5);
  let ticks="";
  for(let i=0;i<20;i++)
    ticks+='<i class="'+(i<ticksOn?("on"+(cur.cpu_pct>=85?" hot":"")):"")+'"></i>';
  const cpuCard='<div class="card span-third"><div class="card-head"><strong>CPU Health</strong>'+
    '<span class="spacer"></span>'+cpuBadge+"</div>"+
    '<div class="metric-row"><span class="cpu-big">'+Math.round(cur.cpu_pct)+'%</span>'+
    '<span class="ticks">'+ticks+"</span></div>"+
    '<div class="chart-wrap"><canvas class="ts" id="chart-cpu"></canvas></div>'+
    chartCaption(hostSeries("cpu"),v=>v.toFixed(1)+"%")+
    '<div class="chart-legend"><span><span class="sw" style="background:#3b82f6"></span>CPU %</span>'+
    '<span><span class="sw" style="background:#a78bfa"></span>Load 1m</span></div>'+
    '<div class="card-spacer"></div>'+
    '<div class="kv detail-rows">'+
    '<div class="row"><span class="k">Load average</span><span class="v">'+cur.load.join(" · ")+"</span></div>"+
    '<div class="row"><span class="k">Cores</span><span class="v">'+cur.cpu_count+" vCPU "+esc(cur.arch||"")+"</span></div>"+
    ((cur.cpu_per_core&&cur.cpu_per_core.length)
      ? '<div class="row"><span class="k">Per core</span><span class="v">'+
        cur.cpu_per_core.map((v,i)=>"c"+i+" "+v+"%").join(" · ")+"</span></div>" : "")+
    '<div class="row"><span class="k">Uptime</span><span class="v">'+fmtUptime(cur.uptime_seconds)+"</span></div>"+
    "</div></div>";

  const healthy=containers.filter(c=>c.health==="healthy").length;
  const running=containers.filter(c=>c.state==="running").length;
  const contRows=containers.slice(0,5).map(c=>{
    const icon=serviceIcon(c.name,c.image);
    const ram=c.stats?fmtBytes(c.stats.mem_used):"-";
    const port=c.ports.length?c.ports[0].split("->").pop().replace("/tcp",""):"-";
    return '<div class="crow"><span class="cicon" style="background:'+icon.bg+";color:"+icon.fg+'">'+
      esc(icon.t)+'</span><span class="meta"><strong>'+esc(c.name)+'</strong>'+
      '<span class="sub">'+ram+" · :"+esc(port)+"</span></span>"+
      '<span class="state '+esc(stateLabel(c))+'">'+esc(stateLabel(c))+"</span></div>";
  }).join("");
  const containersCard='<div class="card span-half"><div class="card-head"><strong>Containers</strong>'+
    '<span class="spacer"></span><span class="badge '+(healthy===running&&running?"good":"warn")+'">'+
    running+" RUNNING · "+healthy+' HEALTHY</span></div>'+
    (cache.containers&&cache.containers.error
      ? '<div class="error-box" style="margin-top:14px">'+esc(cache.containers.error)+"</div>"
      : containers.length?'<div class="clist">'+contRows+"</div>"
      : '<div class="muted" style="margin-top:14px">No containers found.</div>')+
    '<div class="card-spacer"></div>'+
    (containers.length?'<div class="card-actions"><button data-goto="containers">View all containers</button></div>':"")+
    "</div>";

  const projRows=projects.slice(0,3).map(p=>{
    const services=containers.filter(c=>c.compose_project===p.name);
    const badges=services.length
      ? services.map(c=>'<span class="badge '+((stateLabel(c)==="healthy"||stateLabel(c)==="running")?"good":
          (stateLabel(c)==="unhealthy"||stateLabel(c)==="exited")?"bad":"warn")+'">'+
          esc(c.compose_service||c.name)+"</span>").join("")
      : '<span class="muted small">No containers</span>';
    const last=p.last_deployment
      ? "Last: "+esc(p.last_deployment.action.replace("project.",""))+" "+
        esc(p.last_deployment.result)+", "+esc(fmtWhen(p.last_deployment.timestamp))
      : "Never deployed from panel";
    const initials=p.name==="databases"?"db":serviceIcon(p.name,"").t.toLowerCase();
    return '<div class="prow"><div class="prow-top"><span class="cicon" style="background:#e8f1fd;color:#2563eb">'+
      esc(initials)+'</span><span class="meta"><strong>'+esc(p.name)+"</strong>"+
      '<span class="sub mono">~/srv/'+esc(p.relative_path)+"</span></span>"+
      '<button class="primary" data-project-action="redeploy" data-key="'+esc(p.key)+
      '" data-name="'+esc(p.name)+'" data-path="'+esc(p.relative_path)+'">Redeploy</button></div>'+
      '<div class="prow-sub"><span class="svc">'+badges+'</span><span class="last">'+last+"</span></div></div>";
  }).join("");
  const projectsCard='<div class="card span-half"><div class="card-head"><strong>Projects</strong>'+
    '<span class="spacer"></span><span class="chip">'+projects.length+' project(s)</span></div>'+
    (projects.length?'<div class="plist">'+projRows+"</div>"
      : '<div class="muted" style="margin-top:14px">No Compose projects found under ~/srv yet.</div>')+
    '<div class="card-spacer"></div>'+
    '<div class="card-actions"><button data-goto="projects">View projects</button></div></div>';

  const netPeakDown=seriesStats(hostSeries("net_down"));
  const netPeakUp=seriesStats(hostSeries("net_up"));
  const netTotal=(cur.net_rx_total||0)+(cur.net_tx_total||0);
  const netCard='<div class="card span-third"><div class="card-head"><strong>Network</strong>'+
    '<span class="spacer"></span><span class="chip">Total '+fmtBytes(netTotal)+'</span></div>'+
    '<div class="metric-row"><div class="net-pair">'+
    '<div class="net-item"><span class="lab"><span class="sw-dot" style="background:#22c55e"></span>Down</span>'+
    '<span class="val">'+fmtBytes(cur.net_rx_bps)+'/s</span></div>'+
    '<div class="net-item"><span class="lab"><span class="sw-dot" style="background:#5bc8d8"></span>Up</span>'+
    '<span class="val">'+fmtBytes(cur.net_tx_bps)+'/s</span></div>'+
    '</div></div>'+
    '<div class="chart-wrap"><canvas class="ts" id="chart-network"></canvas></div>'+
    chartCaption(hostSeries("net_down"),v=>fmtBytes(v)+"/s")+
    '<div class="chart-legend"><span><span class="sw" style="background:#22c55e"></span>Download</span>'+
    '<span><span class="sw" style="background:#5bc8d8"></span>Upload</span></div>'+
    '<div class="card-spacer"></div>'+
    '<div class="kv detail-rows">'+
    '<div class="row"><span class="k">Downloaded</span><span class="v">'+fmtBytes(cur.net_rx_total||0)+'</span></div>'+
    '<div class="row"><span class="k">Uploaded</span><span class="v">'+fmtBytes(cur.net_tx_total||0)+'</span></div>'+
    '<div class="row"><span class="k">Peak download</span><span class="v">'+
      esc(netPeakDown?fmtBytes(netPeakDown.peak)+"/s · "+fmtClock(netPeakDown.peakTime):"-")+'</span></div>'+
    '<div class="row"><span class="k">Peak upload</span><span class="v">'+
      esc(netPeakUp?fmtBytes(netPeakUp.peak)+"/s · "+fmtClock(netPeakUp.peakTime):"-")+'</span></div>'+
    "</div></div>";
  const mountLabel=(cur.disk_mountpoint||"/")+(cur.disk_filesystem?" ("+cur.disk_filesystem+")":"");
  const diskCard='<div class="card span-third"><div class="card-head"><strong>Disk Usage</strong>'+
    '<span class="spacer"></span><span class="chip">'+fmtGB(cur.disk_used)+" / "+
    fmtGB(cur.disk_total)+"</span></div>"+
    '<div class="metric-row"><span class="cpu-big">'+cur.disk_pct+'%</span>'+
    '<span class="muted small">'+fmtGB(cur.disk_free||0)+" free</span></div>"+
    '<div class="chart-wrap"><canvas class="ts" id="chart-disk"></canvas></div>'+
    chartCaption(hostSeries("disk"),v=>v.toFixed(1)+"%")+
    '<div class="chart-legend"><span><span class="sw" style="background:#a78bfa"></span>Disk %</span></div>'+
    '<div class="card-spacer"></div>'+
    '<div class="kv detail-rows">'+
    '<div class="row"><span class="k">Mount</span><span class="v mono">'+esc(mountLabel)+"</span></div>"+
    (cur.disk_device?'<div class="row"><span class="k">Device</span><span class="v mono">'+
      esc(cur.disk_device)+"</span></div>":"")+
    '<div class="row"><span class="k">Used / Free</span><span class="v">'+fmtGB(cur.disk_used)+
      " / "+fmtGB(cur.disk_free||0)+"</span></div>"+
    (cur.inode_total?'<div class="row"><span class="k">Inodes</span><span class="v">'+
      Number(cur.inode_used||0).toLocaleString()+" / "+
      Number(cur.inode_total).toLocaleString()+" ("+(cur.inode_pct||0)+"%)</span></div>":"")+
    '<div class="row"><span class="k">Read / Write</span><span class="v">'+
      fmtBytes(cur.disk_read_bps||0)+"/s · "+fmtBytes(cur.disk_write_bps||0)+"/s</span></div>"+
    "</div></div>";

  const monData=cache.monitors;
  const monList=monData?monData.monitors:[];
  const monSum=monData?monData.summary:null;
  const monWin=computeMonitorWindow();
  const monBadge=monSum&&monSum.total
    ? '<span class="badge '+(monSum.down?"bad":monSum.up===monSum.total?"good":"warn")+'">'+
      monSum.up+" UP"+(monSum.down?" · "+monSum.down+" DOWN":"")+
      (monSum.paused?" · "+monSum.paused+" PAUSED":"")+"</span>"
    : '<span class="badge neutral">NO MONITORS</span>';
  const monDashSwitch='<span class="range-switch" role="group" aria-label="Monitor day filter">'+
    [["24h","24h"],["today","Today"],["yesterday","Yesterday"]].map(([v,lab])=>
      '<button type="button" data-mon-mode="'+v+'" class="'+(monitorFilter.mode===v?"on":"")+'">'+lab+"</button>").join("")+
    "</span>";
  const monDashRows=monList.slice(0,6).map(m=>{
    const lat=m.last_check?(m.last_check.latency_ms+" ms"):"-";
    return '<div class="mon-dash-row">'+
      '<div class="mon-dash-head"><span class="sdot '+monitorTone(m)+'"></span>'+
      '<strong>'+esc(m.name)+'</strong>'+
      '<span class="tag-chip">'+esc(m.method)+'</span>'+
      (m.is_public?'<span class="tag-chip">Public</span>':"")+
      '<span class="mon-dash-url mono">'+esc(m.url)+'</span>'+
      '<span class="spacer" style="flex:1"></span>'+
      '<span class="chip">'+esc(lat)+'</span>'+monitorStatusBadge(m)+'</div>'+
      '<div class="metric-row"><span class="cpu-big">'+fmtUptimePct(m.uptime_pct)+'</span>'+
      renderUptimeBarsHtml(m)+'</div>'+
      '<div class="uptime-axis"><span>'+esc(monWin.left)+'</span><span>'+esc(monWin.mid)+'</span><span>'+esc(monWin.right)+'</span></div>'+
      '</div>';
  }).join("");
  const apiMonitorsCard='<div class="card span-full"><div class="card-head"><strong>API Monitoring</strong>'+
    '<span class="spacer"></span>'+monDashSwitch+monBadge+'</div>'+
    (monList.length
      ? '<div class="mon-dash-list">'+monDashRows+'</div>'
      : '<div class="muted small" style="margin-top:12px">No API endpoints monitored yet. Add an endpoint to track hourly uptime and expose a public status page.</div>')+
    '<div class="card-actions" style="display:flex;gap:8px;flex-wrap:wrap">'+
    '<button data-goto="monitors">Manage monitors'+(monList.length?" ("+monList.length+")":"")+'</button>'+
    '<button class="primary" data-mon-new>Add monitor</button>'+
    '<a href="/status" target="_blank" rel="noopener"><button type="button">Public status page</button></a>'+
    '</div></div>';

  el.innerHTML=pageHead("Dashboard Overview",rangeSwitch())+
    '<div class="hero-title">Server Health Overview</div>'+
    '<div class="hero-sub">Real-time container, resource, and deployment monitoring for '+
      esc(cur.hostname)+". Charts show the last "+
      (historyRange===300?"5 minutes":historyRange===900?"15 minutes":"hour")+
      " with peaks marked.</div>"+
    '<div class="dash-grid">'+storageCard+memoryCard+cpuCard+netCard+diskCard+
      containersCard+projectsCard+apiMonitorsCard+"</div>";
  drawDashboardCharts();
  markUpdated();
  updateSidebar(cur);
}
function drawDashboardCharts(){
  try{ drawDashboardChartsInner(); }
  catch(error){ console.error("chart rendering failed",error); }
}
function drawDashboardChartsInner(){
  drawChart("chart-cpu",[
    {label:"CPU",color:"#3b82f6",points:hostSeries("cpu")},
    {label:"Load 1m",color:"#a78bfa",points:hostSeries("load")}
  ],v=>v.toFixed(1)+"%");
  drawChart("chart-memory",[
    {label:"RAM",color:"#f59e0b",points:hostSeries("memory")},
    {label:"Swap",color:"#fbbf24",points:hostSeries("swap")}
  ],v=>v.toFixed(1)+"%");
  drawChart("chart-network",[
    {label:"Download",color:"#22c55e",points:hostSeries("net_down")},
    {label:"Upload",color:"#5bc8d8",points:hostSeries("net_up")}
  ],v=>fmtBytes(v)+"/s");
  drawChart("chart-disk",[
    {label:"Disk",color:"#a78bfa",points:hostSeries("disk")}
  ],v=>v.toFixed(1)+"%");
}
function drawMemChart(){ drawDashboardCharts(); }
function updateSidebar(cur){
  if(!cur) return;
  const set=(id,text)=>{const n=document.getElementById(id); if(n) n.textContent=text;};
  set("side-host",cur.hostname);
  set("side-specs",cur.cpu_count+" vCPU, "+fmtBytes(cur.mem_total));
  set("side-os",((cur.os||"")+" "+(cur.arch||"")).trim());
  set("side-addr",location.hostname);
  set("side-uptime",fmtUptime(cur.uptime_seconds));
  set("side-idle-value",cur.mem_pct+"%");
  const below=cur.mem_pct<20;
  const bar=document.getElementById("side-idle-bar");
  if(bar){ bar.style.width=Math.min(100,cur.mem_pct)+"%"; bar.className=below?"":"ok"; }
  const dot=document.getElementById("side-dot");
  if(dot) dot.className="dot"+(below?" amber":"");
  set("side-idle-note",below
    ? "Below the 20% idle line. Real workload keeps the VM honest."
    : "Above the 20% idle line.");
}

/* ---------------- Containers ---------------- */
function containerButtons(c){
  const running=c.state==="running";
  return '<span class="actions">'+
    '<button data-logs="'+esc(c.id)+'" data-name="'+esc(c.name)+'">Logs</button>'+
    (running
      ? '<button data-container-action="restart" data-id="'+esc(c.id)+'" data-name="'+esc(c.name)+'">Restart</button>'+
        '<button class="danger-solid" data-container-action="stop" data-id="'+esc(c.id)+'" data-name="'+esc(c.name)+'">Stop</button>'
      : '<button class="primary" data-container-action="start" data-id="'+esc(c.id)+'" data-name="'+esc(c.name)+'">Start</button>')+
    "</span>";
}
function renderContainers(){
  const el=document.getElementById("view-containers");
  const data=cache.containers;
  const all=data?data.containers:[];
  const running=all.filter(c=>c.state==="running").length;
  const healthy=all.filter(c=>c.health==="healthy").length;
  const q=containerFilter.trim().toLowerCase();
  const shown=q?all.filter(c=>(c.name+" "+c.image).toLowerCase().includes(q)):all;
  let body="";
  if(data&&data.error) body='<div class="error-box">'+esc(data.error)+"</div>";
  if(!shown.length)
    body+='<div class="empty">'+(all.length?"No containers match the filter.":"No containers found.")+"</div>";
  else
    body+='<div class="full-card">'+shown.map(c=>{
      const icon=serviceIcon(c.name,c.image);
      const cpu=c.stats?c.stats.cpu_pct.toFixed(2)+"%":"-";
      const ram=c.stats?fmtBytes(c.stats.mem_used)+
        (c.stats.mem_limit?" / "+fmtBytes(c.stats.mem_limit)+" ("+c.stats.mem_pct+"%)":""):"-";
      const created=c.created?fmtWhen(c.created*1000):"-";
      return '<div class="container-row"><div class="container-top">'+
        '<span class="cicon" style="background:'+icon.bg+";color:"+icon.fg+'">'+esc(icon.t)+'</span>'+
        '<span class="meta"><span class="container-name-line"><strong>'+esc(c.name)+'</strong>'+
        stateBadge(c)+'</span>'+
        '<span class="sub mono">'+esc(c.image)+'</span></span>'+
        containerButtons(c)+'</div>'+
        '<div class="container-metrics">'+
        '<div class="cm-cell"><span class="k">CPU</span><span class="v">'+cpu+'</span></div>'+
        '<div class="cm-cell"><span class="k">RAM</span><span class="v">'+ram+'</span></div>'+
        '<div class="cm-cell"><span class="k">Created</span><span class="v">'+esc(created)+'</span></div>'+
        '<div class="cm-cell"><span class="k">Ports</span><span class="v">'+esc(c.ports.join(", ")||"-")+'</span></div>'+
        '</div>'+
        '<div class="container-charts"><span class="mini-charts">'+
        '<span class="mini-chart"><canvas class="ts mini" id="ccpu-'+esc(c.name)+'"></canvas>'+
        '<span class="cap">CPU peak <strong data-peak="cpu" data-name="'+esc(c.name)+'">-</strong></span></span>'+
        '<span class="mini-chart"><canvas class="ts mini" id="cram-'+esc(c.name)+'"></canvas>'+
        '<span class="cap">RAM peak <strong data-peak="ram" data-name="'+esc(c.name)+'">-</strong></span></span>'+
        '</span></div></div>';
    }).join("")+"</div>";
  el.innerHTML=pageHead("Containers")+
    '<div class="hero-title">Containers</div>'+
    '<div class="hero-sub">'+all.length+" total · "+running+" running · "+healthy+
      " healthy. Actions run through the Docker API on this host.</div>"+
    '<div class="toolbar"><input type="search" id="container-search" placeholder="Filter by name or image…" value="'+
      esc(containerFilter)+'"><span class="spacer"></span>'+
      '<button data-refresh>Refresh</button></div>'+body;
  const search=document.getElementById("container-search");
  search.addEventListener("input",()=>{
    containerFilter=search.value;
    const pos=search.selectionStart;
    renderContainers();
    const again=document.getElementById("container-search");
    again.focus(); again.setSelectionRange(pos,pos);
  });
  drawContainerCharts(shown);
  markUpdated();
}
function drawContainerCharts(list){
  const hist=cache.history?cache.history.containers:{};
  list.forEach(c=>{
    const entry=hist[c.name]||{};
    const cpuPts=slicePoints((entry.cpu||{}).points||[]);
    const ramPts=slicePoints((entry.ram||{}).points||[]);
    drawChart("ccpu-"+c.name,[{label:"CPU",color:"#3b82f6",points:cpuPts}],
              v=>v.toFixed(2)+"%");
    drawChart("cram-"+c.name,[{label:"RAM",color:"#f59e0b",points:ramPts}],
              v=>fmtBytes(v));
    document.querySelectorAll('[data-peak][data-name="'+CSS.escape(c.name)+'"]')
      .forEach(el=>{
        const pts=el.dataset.peak==="cpu"?cpuPts:ramPts;
        const st=seriesStats(pts);
        el.textContent=st?((el.dataset.peak==="cpu"?st.peak.toFixed(2)+"%":fmtBytes(st.peak))+
          " · "+fmtClock(st.peakTime)):"-";
      });
  });
}

/* ---------------- Projects ---------------- */
function renderProjects(){
  const el=document.getElementById("view-projects");
  const projects=cache.projects?cache.projects.projects:[];
  const containers=cache.containers?cache.containers.containers:[];
  let body="";
  if(!projects.length)
    body='<div class="empty">No Compose projects found under ~/srv. '+
         'Create ~/srv/&lt;name&gt;/compose.yaml on the server and it appears here.</div>';
  else
    body='<div class="full-card">'+projects.map(p=>{
      const services=containers.filter(c=>c.compose_project===p.name);
      const badges=services.length
        ? services.map(c=>'<span class="badge '+((stateLabel(c)==="healthy"||stateLabel(c)==="running")?"good":
            (stateLabel(c)==="unhealthy"||stateLabel(c)==="exited")?"bad":"warn")+'">'+
            esc(c.compose_service||c.name)+"</span>").join(" ")
        : '<span class="muted small">No containers</span>';
      const last=p.last_deployment
        ? '<span class="small muted">Last: '+esc(p.last_deployment.action.replace("project.",""))+" "+
          esc(p.last_deployment.result)+" · "+esc(fmtWhen(p.last_deployment.timestamp))+"</span>"
        : '<span class="small muted">Never deployed from panel</span>';
      const initials=p.name==="databases"?"db":serviceIcon(p.name,"").t.toLowerCase();
      const tags=(p.is_git?'<span class="tag-chip">Git</span>':"")+
                 (p.has_env?'<span class="tag-chip">.env</span>':"");
      return '<div class="project-row"><span class="cicon" style="background:#e8f1fd;color:#2563eb">'+
        esc(initials)+'</span><span class="meta"><span class="project-name-line"><strong>'+esc(p.name)+"</strong>"+tags+"</span>"+
        '<span class="sub mono">~/srv/'+esc(p.relative_path)+"/"+esc(p.compose_file)+"</span></span>"+
        '<span class="pinfo"><span class="svc">'+badges+"</span>"+last+"</span>"+
        '<span class="actions">'+
        '<button data-project-edit="'+esc(p.key)+'">Edit</button>'+
        (p.is_git?'<button data-project-action="git-deploy" data-key="'+esc(p.key)+'" data-name="'+esc(p.name)+'" data-path="'+esc(p.relative_path)+'">Git Pull &amp; Deploy</button>':"")+
        '<button class="primary" data-project-action="redeploy" data-key="'+esc(p.key)+'" data-name="'+esc(p.name)+'" data-path="'+esc(p.relative_path)+'">Redeploy</button>'+
        '<button data-project-action="up" data-key="'+esc(p.key)+'" data-name="'+esc(p.name)+'" data-path="'+esc(p.relative_path)+'">Up</button>'+
        '<button class="danger" data-project-action="down" data-key="'+esc(p.key)+'" data-name="'+esc(p.name)+'" data-path="'+esc(p.relative_path)+'">Down</button>'+
        "</span></div>";
    }).join("")+"</div>";
  el.innerHTML=pageHead("Projects")+
    '<div class="hero-title">Compose Projects</div>'+
    '<div class="hero-sub">Discovered under ~/srv. Compose files stay the source of truth; '+
    'create, edit, clone from Git, or run <span class="mono">docker compose pull &amp;&amp; docker compose up -d</span>.</div>'+
    '<div class="toolbar"><span class="muted small">'+projects.length+' project(s)</span>'+
    '<span class="spacer"></span><button data-refresh>Refresh</button>'+
    '<button class="primary" data-project-new>New project</button></div>'+body;
  markUpdated();
}

/* ---------------- Project Create & Edit Modals ---------------- */
const STARTER_COMPOSE = [
  "services:",
  "  app:",
  "    image: nginx:alpine",
  "    restart: unless-stopped",
  "    ports:",
  '      - "127.0.0.1:8081:80"',
  ""
].join("\\n");
let sheetState={mode:"",tab:"compose",key:"",busy:false};

function closeSheet(){
  if(sheetState.busy) return;
  document.getElementById("sheet-backdrop").classList.remove("open");
  sheetState={mode:"",tab:"compose",key:"",busy:false};
}
function showSheetError(msg){
  const el=document.getElementById("sheet-error");
  if(!el) return;
  el.textContent=msg||"";
  el.classList.toggle("open",Boolean(msg));
}
function bindTabIndent(textarea){
  if(!textarea) return;
  textarea.addEventListener("keydown",e=>{
    if(e.key==="Tab"){
      e.preventDefault();
      const s=textarea.selectionStart, end=textarea.selectionEnd;
      textarea.value=textarea.value.slice(0,s)+"  "+textarea.value.slice(end);
      textarea.selectionStart=textarea.selectionEnd=s+2;
    }
  });
}
function suggestDirFromRepo(url){
  const clean=(url||"").trim().replace(/\\/+$/,"").replace(/\\.git$/i,"");
  const tail=clean.split(/[\\/:]/).pop()||"";
  return tail.toLowerCase().replace(/[^a-z0-9._-]+/g,"-").replace(/^[-_.]+/,"");
}
function renderNewProjectSheet(){
  const tab=sheetState.tab;
  document.getElementById("sheet-title").textContent="New Compose Project";
  document.getElementById("sheet-sub").textContent="Creates a real project folder under ~/srv that also works with manual CLI commands.";
  const tabsHtml='<div class="sheet-tabs" role="tablist">'+
    '<button type="button" data-sheet-tab="compose" class="'+(tab==="compose"?"on":"")+'">Compose file</button>'+
    '<button type="button" data-sheet-tab="git" class="'+(tab==="git"?"on":"")+'">Git repository</button></div>'+
    '<div class="sheet-error" id="sheet-error"></div>';
  const body=document.getElementById("sheet-body");
  const foot=document.getElementById("sheet-foot");
  if(tab==="compose"){
    body.innerHTML=tabsHtml+
      '<div class="field-row">'+
      '<div class="field"><label for="np-path">Directory under ~/srv</label>'+
      '<input id="np-path" placeholder="e.g. n8n or apps/blog" autocomplete="off" spellcheck="false">'+
      '<span class="hint" id="np-preview">Target: ~/srv/&lt;name&gt;/compose.yaml</span></div>'+
      '<div class="field"><label for="np-file">Compose filename</label>'+
      '<select id="np-file"><option value="compose.yaml">compose.yaml</option>'+
      '<option value="compose.yml">compose.yml</option>'+
      '<option value="docker-compose.yaml">docker-compose.yaml</option>'+
      '<option value="docker-compose.yml">docker-compose.yml</option></select>'+
      '<span class="hint">Validated with docker compose config before saving.</span></div></div>'+
      '<div class="field"><label for="np-content">Compose YAML</label>'+
      '<textarea id="np-content" class="editor" spellcheck="false"></textarea></div>'+
      '<details class="env-box"><summary>Optional .env file (write-only, mode 600) <span class="muted small">Expand</span></summary>'+
      '<div class="env-inner"><span class="hint">For security, .env contents are never displayed again after saving.</span>'+
      '<textarea id="np-env" class="editor env-input" placeholder="KEY=value" spellcheck="false"></textarea></div></details>';
    document.getElementById("np-content").value=STARTER_COMPOSE;
    bindTabIndent(document.getElementById("np-content"));
    const updatePreview=()=>{
      const p=(document.getElementById("np-path").value||"").trim().replace(/^\\/+|\\/+$/g,"")||"<name>";
      const f=document.getElementById("np-file").value;
      document.getElementById("np-preview").textContent="Target: ~/srv/"+p+"/"+f;
    };
    document.getElementById("np-path").addEventListener("input",updatePreview);
    document.getElementById("np-file").addEventListener("change",updatePreview);
    foot.innerHTML='<button type="button" id="sheet-cancel">Cancel</button>'+
      '<button type="button" id="np-create-only">Create</button>'+
      '<button type="button" class="primary" id="np-create-deploy">Create &amp; Deploy</button>';
    document.getElementById("sheet-cancel").addEventListener("click",closeSheet);
    document.getElementById("np-create-only").addEventListener("click",()=>submitNewCompose(false));
    document.getElementById("np-create-deploy").addEventListener("click",()=>submitNewCompose(true));
    document.getElementById("np-path").focus();
  }else{
    body.innerHTML=tabsHtml+
      '<div class="field"><label for="ng-url">Repository URL</label>'+
      '<input id="ng-url" placeholder="https://github.com/org/repo.git or git@github.com:org/repo.git" autocomplete="off" spellcheck="false">'+
      '<span class="hint">Uses host git credentials or SSH keys for private repositories.</span></div>'+
      '<div class="field-row">'+
      '<div class="field"><label for="ng-path">Directory under ~/srv</label>'+
      '<input id="ng-path" placeholder="e.g. my-app" autocomplete="off" spellcheck="false">'+
      '<span class="hint" id="ng-preview">Target: ~/srv/&lt;name&gt;</span></div>'+
      '<div class="field"><label for="ng-branch">Branch (optional)</label>'+
      '<input id="ng-branch" placeholder="default branch" autocomplete="off" spellcheck="false">'+
      '<span class="hint">Leave blank to clone the repository default branch.</span></div></div>'+
      '<details class="env-box"><summary>Optional .env file (write-only, mode 600) <span class="muted small">Expand</span></summary>'+
      '<div class="env-inner"><span class="hint">Written into the cloned folder before docker compose runs. Never shown back.</span>'+
      '<textarea id="ng-env" class="editor env-input" placeholder="KEY=value" spellcheck="false"></textarea></div></details>'+
      '<div class="sheet-note">Clone &amp; Deploy runs <span class="mono">git clone</span> into ~/srv, then runs '+
      '<span class="mono">docker compose pull &amp;&amp; docker compose up -d</span> if a Compose file is present.</div>';
    let manualPath=false;
    const urlEl=document.getElementById("ng-url"), pathEl=document.getElementById("ng-path");
    const updatePreview=()=>{
      const p=(pathEl.value||"").trim().replace(/^\\/+|\\/+$/g,"")||"<name>";
      document.getElementById("ng-preview").textContent="Target: ~/srv/"+p;
    };
    pathEl.addEventListener("input",()=>{ manualPath=Boolean(pathEl.value.trim()); updatePreview(); });
    urlEl.addEventListener("input",()=>{
      if(!manualPath){ pathEl.value=suggestDirFromRepo(urlEl.value); updatePreview(); }
    });
    foot.innerHTML='<button type="button" id="sheet-cancel">Cancel</button>'+
      '<button type="button" id="ng-clone-only">Clone only</button>'+
      '<button type="button" class="primary" id="ng-clone-deploy">Clone &amp; Deploy</button>';
    document.getElementById("sheet-cancel").addEventListener("click",closeSheet);
    document.getElementById("ng-clone-only").addEventListener("click",()=>submitGitClone(false));
    document.getElementById("ng-clone-deploy").addEventListener("click",()=>submitGitClone(true));
    urlEl.focus();
  }
}
function openNewProjectModal(tab){
  sheetState={mode:"new",tab:tab||"compose",key:"",busy:false};
  renderNewProjectSheet();
  document.getElementById("sheet-backdrop").classList.add("open");
}
async function submitNewCompose(deploy){
  if(sheetState.busy) return;
  showSheetError("");
  const path=(document.getElementById("np-path").value||"").trim();
  const compose_file=document.getElementById("np-file").value;
  const content=document.getElementById("np-content").value;
  const env_content=(document.getElementById("np-env")||{}).value||"";
  sheetState.busy=true;
  document.querySelectorAll("#sheet-foot button").forEach(b=>b.disabled=true);
  try{
    const res=await postJson("/api/projects/create",{path,compose_file,content,env_content,deploy});
    sheetState.busy=false;
    closeSheet();
    if(res.job_id){
      openModal((res.project&&res.project.name||path)+": deploy","Job started…");
      pollJob(res.job_id);
    }else{
      toast("Created ~/srv/"+path+"/"+compose_file);
      refreshActive();
    }
  }catch(error){
    sheetState.busy=false;
    document.querySelectorAll("#sheet-foot button").forEach(b=>b.disabled=false);
    showSheetError(error.message);
  }
}
async function submitGitClone(deploy){
  if(sheetState.busy) return;
  showSheetError("");
  const repo_url=(document.getElementById("ng-url").value||"").trim();
  const path=(document.getElementById("ng-path").value||"").trim();
  const branch=(document.getElementById("ng-branch").value||"").trim();
  const env_content=(document.getElementById("ng-env")||{}).value||"";
  sheetState.busy=true;
  document.querySelectorAll("#sheet-foot button").forEach(b=>b.disabled=true);
  try{
    const res=await postJson("/api/projects/clone",{path,repo_url,branch,env_content,deploy});
    sheetState.busy=false;
    closeSheet();
    openModal(path+": "+(deploy?"clone & deploy":"git clone"),"Job started…");
    pollJob(res.job_id);
  }catch(error){
    sheetState.busy=false;
    document.querySelectorAll("#sheet-foot button").forEach(b=>b.disabled=false);
    showSheetError(error.message);
  }
}
async function openEditProjectModal(key){
  sheetState={mode:"edit",tab:"compose",key:key,busy:false};
  document.getElementById("sheet-title").textContent="Edit Compose File";
  document.getElementById("sheet-sub").textContent="Loading…";
  document.getElementById("sheet-body").innerHTML='<div class="muted small">Loading compose file…</div>';
  document.getElementById("sheet-foot").innerHTML='<button type="button" id="sheet-cancel">Cancel</button>';
  document.getElementById("sheet-cancel").addEventListener("click",closeSheet);
  document.getElementById("sheet-backdrop").classList.add("open");
  try{
    const data=await api("/api/projects/"+encodeURIComponent(key)+"/compose");
    document.getElementById("sheet-title").textContent="Edit "+data.name;
    document.getElementById("sheet-sub").textContent="~/srv/"+data.relative_path+"/"+data.compose_file;
    document.getElementById("sheet-body").innerHTML=
      '<div class="sheet-error" id="sheet-error"></div>'+
      '<div class="field"><label for="ep-content">Compose YAML</label>'+
      '<textarea id="ep-content" class="editor" spellcheck="false"></textarea>'+
      '<span class="hint">Validated with docker compose config before overwriting the file.</span></div>'+
      '<details class="env-box"><summary>Replace .env file (write-only) <span class="muted small">'+
      (data.has_env?"Existing .env hidden":"Not present")+'</span></summary>'+
      '<div class="env-inner"><span class="hint">Existing .env contents are never read or shown. Leave empty to keep current .env unchanged.</span>'+
      '<textarea id="ep-env" class="editor env-input" placeholder="Leave empty to keep existing .env" spellcheck="false"></textarea></div></details>';
    const ed=document.getElementById("ep-content");
    ed.value=data.content||"";
    bindTabIndent(ed);
    document.getElementById("sheet-foot").innerHTML=
      '<button type="button" id="sheet-cancel">Cancel</button>'+
      '<button type="button" id="ep-save">Save</button>'+
      '<button type="button" class="primary" id="ep-save-deploy">Save &amp; Redeploy</button>';
    document.getElementById("sheet-cancel").addEventListener("click",closeSheet);
    document.getElementById("ep-save").addEventListener("click",()=>submitEditCompose(key,data.name,false));
    document.getElementById("ep-save-deploy").addEventListener("click",()=>submitEditCompose(key,data.name,true));
  }catch(error){
    document.getElementById("sheet-body").innerHTML='<div class="error-box">'+esc(error.message)+"</div>";
  }
}
async function submitEditCompose(key,name,deploy){
  if(sheetState.busy) return;
  showSheetError("");
  const content=document.getElementById("ep-content").value;
  const env_content=(document.getElementById("ep-env")||{}).value||"";
  sheetState.busy=true;
  document.querySelectorAll("#sheet-foot button").forEach(b=>b.disabled=true);
  try{
    const res=await postJson("/api/projects/"+encodeURIComponent(key)+"/compose",{content,env_content,deploy});
    sheetState.busy=false;
    closeSheet();
    if(res.job_id){
      openModal(name+": redeploy","Job started…");
      pollJob(res.job_id);
    }else{
      toast(name+": compose file saved");
      refreshActive();
    }
  }catch(error){
    sheetState.busy=false;
    document.querySelectorAll("#sheet-foot button").forEach(b=>b.disabled=false);
    showSheetError(error.message);
  }
}
document.getElementById("sheet-close").addEventListener("click",closeSheet);
document.getElementById("sheet-backdrop").addEventListener("click",event=>{
  if(event.target.id==="sheet-backdrop") closeSheet();
});

/* ---------------- API Monitors ---------------- */
function setMonitorMode(mode,dateIso){
  monitorFilter.mode=mode;
  if(dateIso) monitorFilter.date=dateIso;
  else if(mode==="today") monitorFilter.date=todayIsoLocal();
  else if(mode==="yesterday") monitorFilter.date=shiftIsoDate(todayIsoLocal(),-1);
  if(["24h","today","yesterday","3d","7d","30d"].includes(mode)){
    try{localStorage.setItem("panel-mon-mode",mode);}catch(e){}
  }
  delete inflight.monitors;
  lastFetchAt.monitors=0;
  fetchKey("monitors").catch(()=>{});
}
function renderMonitors(){
  const el=document.getElementById("view-monitors");
  const data=cache.monitors;
  const win=computeMonitorWindow();
  const today=todayIsoLocal();
  const activeDate=monitorFilter.mode==="date"?monitorFilter.date:
                   monitorFilter.mode==="yesterday"?shiftIsoDate(today,-1):today;
  const presets=[["24h","24h"],["today","Today"],["yesterday","Yesterday"],["3d","3d"],["7d","7d"],["30d","30d"]];
  const presetBar='<span class="range-switch" role="group" aria-label="Time window">'+
    presets.map(([v,lab])=>'<button type="button" data-mon-mode="'+v+'" class="'+(monitorFilter.mode===v?"on":"")+'">'+lab+"</button>").join("")+
    '</span>';
  const dayPicker='<span class="day-picker" aria-label="Filter by day">'+
    '<button type="button" data-mon-day-step="-1" title="Previous day">&lsaquo;</button>'+
    '<input type="date" id="mon-date-input" value="'+esc(activeDate)+'" max="'+esc(today)+'" aria-label="Pick date">'+
    '<button type="button" data-mon-day-step="1" title="Next day"'+(activeDate>=today?" disabled":"")+'>&rsaquo;</button>'+
    '</span>';

  if(!data){
    el.innerHTML=pageHead("API Monitors")+
      '<div class="hero-title">API Monitors</div>'+
      '<div class="hero-sub">Hourly HTTP uptime tracking, response time charts, and public status page.</div>'+
      '<div class="mon-grid" style="margin-top:16px"><div class="skeleton" style="min-height:220px"></div>'+
      '<div class="skeleton" style="min-height:220px"></div></div>';
    return;
  }

  const all=data.monitors||[];
  const sum=data.summary||{total:0,up:0,down:0,paused:0,pending:0,public_count:0,overall_uptime_pct:null,avg_latency_ms:null};
  const settings=data.settings||{public_enabled:true,public_title:"API Status",public_description:""};
  const q=(monitorFilter.query||"").trim().toLowerCase();
  const shown=all.filter(m=>{
    if(monitorFilter.status==="up"&&m.status!=="up") return false;
    if(monitorFilter.status==="down"&&m.status!=="down") return false;
    if(monitorFilter.status==="public"&&!m.is_public) return false;
    if(q&&!(m.name+" "+m.url+" "+(m.group_name||"")).toLowerCase().includes(q)) return false;
    return true;
  });

  const summaryHtml='<div class="mon-summary">'+
    '<div class="mon-stat"><span class="k">Endpoints Up</span>'+
    '<span class="v">'+sum.up+' / '+sum.total+'</span>'+
    '<span class="sub">'+(sum.down?sum.down+" down · ":"")+(sum.paused?sum.paused+" paused · ":"")+
    (sum.pending?sum.pending+" pending":"All checked")+'</span></div>'+
    '<div class="mon-stat"><span class="k">Window Uptime</span>'+
    '<span class="v">'+fmtUptimePct(sum.overall_uptime_pct)+'</span>'+
    '<span class="sub">'+esc(win.mid)+'</span></div>'+
    '<div class="mon-stat"><span class="k">Avg Response</span>'+
    '<span class="v">'+(sum.avg_latency_ms!==null&&sum.avg_latency_ms!==undefined?sum.avg_latency_ms+" ms":"--")+'</span>'+
    '<span class="sub">Across active checks</span></div>'+
    '<div class="mon-stat"><span class="k">Public Status</span>'+
    '<span class="v">'+(settings.public_enabled?"Enabled":"Off")+'</span>'+
    '<span class="sub">'+sum.public_count+' public · <a href="/status" target="_blank" rel="noopener" style="color:var(--blue);font-weight:600">/status</a></span></div>'+
    '</div>';

  const statusFilters=[["all","All"],["up","Up"],["down","Down"],["public","Public"]].map(([v,lab])=>
    '<button type="button" data-mon-status="'+v+'" class="'+(monitorFilter.status===v?"on":"")+'">'+lab+"</button>").join("");

  let cardsHtml="";
  if(!shown.length){
    cardsHtml='<div class="empty">'+(all.length
      ? "No monitors match the current search or status filter."
      : 'No API monitors configured yet. Click <strong>Add monitor</strong> to start tracking endpoints.')+'</div>';
  }else{
    cardsHtml='<div class="mon-grid">'+shown.map(m=>{
      const last=m.last_check;
      const latestText=!last ? "Waiting for first check"
        : last.ok ? ("HTTP "+(last.status_code||"OK")+" · "+last.latency_ms+" ms")
        : '<span class="mon-err">'+esc(last.error||("HTTP "+(last.status_code||"ERR")))+' · '+last.latency_ms+' ms</span>';
      const checkedText=last?fmtWhen(last.checked_at*1000):"-";
      return '<div class="card"><div class="card-head">'+
        '<span class="sdot '+monitorTone(m)+'"></span>'+
        '<strong>'+esc(m.name)+'</strong>'+
        (m.group_name?'<span class="tag-chip">'+esc(m.group_name)+'</span>':"")+
        (m.is_public?'<span class="tag-chip">Public</span>':"")+
        '<span class="spacer"></span>'+
        '<span class="chip">'+esc(m.method)+'</span>'+
        monitorStatusBadge(m)+'</div>'+
        '<div class="metric-row"><span class="cpu-big">'+fmtUptimePct(m.uptime_pct)+'</span>'+
        renderUptimeBarsHtml(m)+'</div>'+
        '<div class="uptime-axis"><span>'+esc(win.left)+'</span><span>'+esc(win.mid)+'</span><span>'+esc(win.right)+'</span></div>'+
        '<div class="chart-wrap"><canvas class="ts compact" id="mon-lat-'+esc(m.id)+'"></canvas></div>'+
        chartCaption(m.latency_points||[],v=>Math.round(v)+" ms")+
        '<div class="card-spacer"></div>'+
        '<div class="kv detail-rows">'+
        '<div class="row"><span class="k">Endpoint</span><span class="v mono" title="'+esc(m.url)+'">'+esc(m.url)+'</span></div>'+
        '<div class="row"><span class="k">Latest</span><span class="v">'+latestText+'</span></div>'+
        '<div class="row"><span class="k">Checks</span><span class="v">'+m.up_checks+' / '+m.total_checks+' ok · every '+m.interval_seconds+'s</span></div>'+
        '<div class="row"><span class="k">Last checked</span><span class="v">'+esc(checkedText)+'</span></div>'+
        '</div>'+
        '<div class="mon-card-actions">'+
        '<button type="button" data-mon-check="'+esc(m.id)+'">Check now</button>'+
        '<button type="button" data-mon-toggle="'+esc(m.id)+'">'+(m.enabled?"Pause":"Resume")+'</button>'+
        '<button type="button" data-mon-edit="'+esc(m.id)+'">Edit</button>'+
        '<span class="spacer"></span>'+
        '<button type="button" class="danger" data-mon-delete="'+esc(m.id)+'" data-name="'+esc(m.name)+'">Delete</button>'+
        '</div></div>';
    }).join("")+'</div>';
  }

  const incidents=data.incidents||[];
  const incHtml=incidents.length
    ? '<div class="card inc-card"><div class="card-head"><strong>Recent Incidents</strong>'+
      '<span class="spacer"></span><span class="chip">'+incidents.length+' in window</span></div>'+
      '<div class="timeline" style="margin-top:8px">'+incidents.slice(0,12).map(inc=>
        '<div class="trow" style="padding:10px 0"><span class="when">'+esc(fmtWhen(inc.checked_at*1000))+'</span>'+
        '<span class="what"><strong>'+esc(inc.monitor_name)+'</strong> '+
        '<span class="muted">'+esc(inc.error||"Check failed")+'</span></span>'+
        '<span class="badge bad">'+(inc.status_code?"HTTP "+inc.status_code:"DOWN")+' · '+inc.latency_ms+' ms</span></div>'
      ).join("")+'</div></div>'
    : "";

  el.innerHTML=pageHead("API Monitors")+
    '<div class="hero-title">API Monitors</div>'+
    '<div class="hero-sub">Hourly availability bars, latency history, and public status publishing for your APIs and services.</div>'+
    summaryHtml+
    '<div class="mon-filter-bar">'+
    presetBar+dayPicker+
    '<span class="spacer"></span>'+
    '<button type="button" data-mon-pub-settings>Public settings</button>'+
    '<a href="/status" target="_blank" rel="noopener"><button type="button">Open /status</button></a>'+
    '<button type="button" class="primary" data-mon-new>Add monitor</button>'+
    '</div>'+
    '<div class="toolbar" style="margin-top:0">'+
    '<input type="search" id="mon-search" placeholder="Filter by name, URL, or group…" value="'+esc(monitorFilter.query)+'">'+
    '<span class="range-switch" role="group" aria-label="Status filter">'+statusFilters+'</span>'+
    '<span class="spacer"></span>'+
    '<button type="button" data-refresh>Refresh</button></div>'+
    cardsHtml+incHtml;

  const search=document.getElementById("mon-search");
  if(search){
    search.addEventListener("input",()=>{
      monitorFilter.query=search.value;
      const pos=search.selectionStart;
      renderMonitors();
      const again=document.getElementById("mon-search");
      if(again){ again.focus(); again.setSelectionRange(pos,pos); }
    });
  }
  const dateInput=document.getElementById("mon-date-input");
  if(dateInput){
    dateInput.addEventListener("change",()=>{
      if(dateInput.value) setMonitorMode("date",dateInput.value);
    });
  }
  drawMonitorCharts(shown);
  markUpdated();
}
function drawMonitorCharts(list){
  (list||[]).forEach(m=>{
    const color=m.status==="down"?"#dc2626":m.status==="paused"?"#8a94a6":"#3b82f6";
    drawChart("mon-lat-"+m.id,[{label:"Latency",color:color,points:m.latency_points||[]}],v=>Math.round(v)+" ms");
  });
}
function openMonitorSheet(mon){
  const isEdit=Boolean(mon);
  sheetState={mode:isEdit?"mon-edit":"mon-new",tab:"",key:isEdit?mon.id:"",busy:false};
  document.getElementById("sheet-title").textContent=isEdit?("Edit "+mon.name):"Add API Monitor";
  document.getElementById("sheet-sub").textContent="Checks run on the server and aggregate into hourly uptime bars.";
  const headersStr=isEdit&&mon.headers&&Object.keys(mon.headers).length
    ? JSON.stringify(mon.headers,null,2) : "";
  const methods=["GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS"];
  const intervals=[[30,"30 seconds"],[60,"1 minute"],[120,"2 minutes"],[300,"5 minutes"],[600,"10 minutes"],[900,"15 minutes"],[1800,"30 minutes"],[3600,"1 hour"]];
  const curInt=isEdit?mon.interval_seconds:60;
  const intHasPreset=intervals.some(([v])=>v===curInt);
  document.getElementById("sheet-body").innerHTML=
    '<div class="sheet-error" id="sheet-error"></div>'+
    '<div class="field-row">'+
    '<div class="field"><label for="m-name">Display name</label>'+
    '<input id="m-name" placeholder="e.g. Auth API" value="'+esc(isEdit?mon.name:"")+'" maxlength="80"></div>'+
    '<div class="field"><label for="m-group">Group (optional)</label>'+
    '<input id="m-group" placeholder="e.g. Core Services" value="'+esc(isEdit?(mon.group_name||""):"")+'" maxlength="50"></div></div>'+
    '<div class="field-row" style="grid-template-columns:130px minmax(0,1fr)">'+
    '<div class="field"><label for="m-method">Method</label>'+
    '<select id="m-method">'+methods.map(md=>'<option value="'+md+'"'+(isEdit&&mon.method===md?" selected":"")+'>'+md+'</option>').join("")+'</select></div>'+
    '<div class="field"><label for="m-url">Endpoint URL</label>'+
    '<input id="m-url" placeholder="https://api.example.com/health" value="'+esc(isEdit?mon.url:"")+'" autocomplete="off" spellcheck="false"></div></div>'+
    '<div class="field-row">'+
    '<div class="field"><label for="m-interval">Check interval</label>'+
    '<select id="m-interval">'+
    (intHasPreset?"":'<option value="'+curInt+'" selected>'+curInt+' seconds</option>')+
    intervals.map(([v,lab])=>'<option value="'+v+'"'+(curInt===v?" selected":"")+'>'+lab+'</option>').join("")+
    '</select></div>'+
    '<div class="field"><label for="m-timeout">Timeout (seconds)</label>'+
    '<input id="m-timeout" type="number" min="1" max="60" value="'+esc(isEdit?mon.timeout_seconds:10)+'"></div></div>'+
    '<div class="field-row">'+
    '<div class="field"><label for="m-expected">Expected HTTP status</label>'+
    '<input id="m-expected" placeholder="200-299" value="'+esc(isEdit?mon.expected_status:"200-299")+'" spellcheck="false">'+
    '<span class="hint">Supports single codes or ranges, e.g. 200-299, 200,204.</span></div>'+
    '<div class="field"><label for="m-keyword">Body keyword (optional)</label>'+
    '<input id="m-keyword" placeholder="e.g. &quot;status&quot;:&quot;ok&quot;" value="'+esc(isEdit?(mon.keyword||""):"")+'" spellcheck="false">'+
    '<span class="hint">Optional text that must appear in the response body.</span></div></div>'+
    '<div class="toggle-list">'+
    '<div class="toggle-row"><div class="tl-meta"><span class="tl-title">Show on public status page</span>'+
    '<span class="tl-sub">Visible at /status without admin sign-in.</span></div>'+
    '<label class="toggle"><input type="checkbox" id="m-public"'+(isEdit?(mon.is_public?" checked":""):" checked")+'><span class="switch-track"></span></label></div>'+
    '<div class="toggle-row"><div class="tl-meta"><span class="tl-title">Display URL on public page</span>'+
    '<span class="tl-sub">Keep off for internal endpoints or private hostnames.</span></div>'+
    '<label class="toggle"><input type="checkbox" id="m-show-url"'+(isEdit&&mon.show_url_public?" checked":"")+'><span class="switch-track"></span></label></div>'+
    '<div class="toggle-row"><div class="tl-meta"><span class="tl-title">Active monitoring</span>'+
    '<span class="tl-sub">Disable to pause scheduled checks while keeping history.</span></div>'+
    '<label class="toggle"><input type="checkbox" id="m-enabled"'+(isEdit?(mon.enabled?" checked":""):" checked")+'><span class="switch-track"></span></label></div>'+
    '</div>'+
    '<details class="env-box"><summary>Advanced request options (TLS, headers, body) <span class="muted small">Expand</span></summary>'+
    '<div class="env-inner">'+
    '<div class="toggle-row"><div class="tl-meta"><span class="tl-title">Verify TLS certificate</span>'+
    '<span class="tl-sub">Turn off only for self-signed local HTTPS services.</span></div>'+
    '<label class="toggle"><input type="checkbox" id="m-tls"'+(isEdit?(mon.verify_tls?" checked":""):" checked")+'><span class="switch-track"></span></label></div>'+
    '<div class="toggle-row"><div class="tl-meta"><span class="tl-title">Follow HTTP redirects</span>'+
    '<span class="tl-sub">Follow 3xx responses automatically.</span></div>'+
    '<label class="toggle"><input type="checkbox" id="m-redir"'+(isEdit?(mon.follow_redirects?" checked":""):" checked")+'><span class="switch-track"></span></label></div>'+
    '<div class="field"><label for="m-headers">Custom headers (JSON object)</label>'+
    '<textarea id="m-headers" class="editor env-input" placeholder="{&quot;Authorization&quot;: &quot;Bearer ...&quot;}" spellcheck="false"></textarea>'+
    '<span class="hint">Headers are never exposed on the public status page.</span></div>'+
    '<div class="field"><label for="m-body">Request body (POST / PUT / PATCH)</label>'+
    '<textarea id="m-body" class="editor env-input" placeholder="{&quot;ping&quot;: true}" spellcheck="false"></textarea></div>'+
    '</div></details>';
  document.getElementById("m-headers").value=headersStr;
  document.getElementById("m-body").value=isEdit?(mon.body||""):"";
  document.getElementById("sheet-foot").innerHTML=
    '<button type="button" id="sheet-cancel">Cancel</button>'+
    '<button type="button" class="primary" id="m-save">'+(isEdit?"Save changes":"Create monitor")+'</button>';
  document.getElementById("sheet-cancel").addEventListener("click",closeSheet);
  document.getElementById("m-save").addEventListener("click",()=>submitMonitorSheet(isEdit?mon.id:null));
  document.getElementById("sheet-backdrop").classList.add("open");
  document.getElementById("m-name").focus();
}
async function submitMonitorSheet(editId){
  if(sheetState.busy) return;
  showSheetError("");
  let headers={};
  const rawH=(document.getElementById("m-headers").value||"").trim();
  if(rawH){
    try{ headers=JSON.parse(rawH); }
    catch(e){ showSheetError('Custom headers must be valid JSON (e.g. {"X-Key": "value"}).'); return; }
  }
  const payload={
    name:(document.getElementById("m-name").value||"").trim(),
    group_name:(document.getElementById("m-group").value||"").trim(),
    method:document.getElementById("m-method").value,
    url:(document.getElementById("m-url").value||"").trim(),
    interval_seconds:Number(document.getElementById("m-interval").value)||60,
    timeout_seconds:Number(document.getElementById("m-timeout").value)||10,
    expected_status:(document.getElementById("m-expected").value||"200-299").trim(),
    keyword:(document.getElementById("m-keyword").value||"").trim(),
    is_public:document.getElementById("m-public").checked,
    show_url_public:document.getElementById("m-show-url").checked,
    enabled:document.getElementById("m-enabled").checked,
    verify_tls:document.getElementById("m-tls").checked,
    follow_redirects:document.getElementById("m-redir").checked,
    headers:headers,
    body:document.getElementById("m-body").value||""
  };
  sheetState.busy=true;
  document.querySelectorAll("#sheet-foot button").forEach(b=>b.disabled=true);
  try{
    const path=editId?("/api/monitors/"+encodeURIComponent(editId)+"/update"):"/api/monitors";
    await postJson(path,payload);
    sheetState.busy=false;
    closeSheet();
    toast(editId?"Monitor updated":"Monitor added — running initial check");
    delete inflight.monitors;
    lastFetchAt.monitors=0;
    await fetchKey("monitors");
    setTimeout(()=>fetchKey("monitors").catch(()=>{}),1800);
  }catch(error){
    sheetState.busy=false;
    document.querySelectorAll("#sheet-foot button").forEach(b=>b.disabled=false);
    showSheetError(error.message);
  }
}
function openPublicSettingsSheet(){
  const settings=(cache.monitors&&cache.monitors.settings)||{
    public_enabled:true,public_title:"API Status",
    public_description:"Live availability and hourly uptime status for monitored services.",
    public_listener:null
  };
  const publicUrl=location.origin+"/status";
  sheetState={mode:"mon-pub",tab:"",key:"",busy:false};
  document.getElementById("sheet-title").textContent="Public Status Page Settings";
  document.getElementById("sheet-sub").textContent="Share hourly API uptime publicly without granting panel access.";
  document.getElementById("sheet-body").innerHTML=
    '<div class="sheet-error" id="sheet-error"></div>'+
    '<div class="pub-url-box"><code id="pub-url-val">'+esc(publicUrl)+'</code>'+
    '<button type="button" id="pub-copy-btn">Copy</button>'+
    '<a href="/status" target="_blank" rel="noopener"><button type="button">Open</button></a></div>'+
    '<div class="toggle-row"><div class="tl-meta"><span class="tl-title">Enable public status page</span>'+
    '<span class="tl-sub">Serves /status and /api/public/status without authentication.</span></div>'+
    '<label class="toggle"><input type="checkbox" id="ps-enabled"'+(settings.public_enabled?" checked":"")+'><span class="switch-track"></span></label></div>'+
    '<div class="field"><label for="ps-title">Page title</label>'+
    '<input id="ps-title" value="'+esc(settings.public_title||"API Status")+'" maxlength="80"></div>'+
    '<div class="field"><label for="ps-desc">Page description</label>'+
    '<input id="ps-desc" value="'+esc(settings.public_description||"")+'" maxlength="240"></div>'+
    '<div class="sheet-note">To expose only the status page on a public domain, reverse-proxy only '+
    '<span class="mono">/status</span>, <span class="mono">/api/public/status</span>, and <span class="mono">/favicon.ico</span>, '+
    'or set <span class="mono">PANEL_PUBLIC_PORT</span> in <span class="mono">/etc/oracle-panel.env</span> to bind a dedicated read-only listener.'+
    (settings.public_listener?' Active listener: <span class="mono">'+esc(settings.public_listener)+'</span>.':"")+'</div>';
  document.getElementById("pub-copy-btn").addEventListener("click",()=>{
    if(navigator.clipboard&&navigator.clipboard.writeText)
      navigator.clipboard.writeText(publicUrl).then(()=>toast("Public URL copied"),()=>toast("Copy failed",true));
    else toast("Clipboard unavailable",true);
  });
  document.getElementById("sheet-foot").innerHTML=
    '<button type="button" id="sheet-cancel">Cancel</button>'+
    '<button type="button" class="primary" id="ps-save">Save settings</button>';
  document.getElementById("sheet-cancel").addEventListener("click",closeSheet);
  document.getElementById("ps-save").addEventListener("click",async()=>{
    if(sheetState.busy) return;
    showSheetError("");
    sheetState.busy=true;
    document.querySelectorAll("#sheet-foot button").forEach(b=>b.disabled=true);
    try{
      await postJson("/api/monitors/settings",{
        public_enabled:document.getElementById("ps-enabled").checked,
        public_title:(document.getElementById("ps-title").value||"").trim(),
        public_description:(document.getElementById("ps-desc").value||"").trim()
      });
      sheetState.busy=false;
      closeSheet();
      toast("Public status settings saved");
      delete inflight.monitors;
      lastFetchAt.monitors=0;
      await fetchKey("monitors");
    }catch(error){
      sheetState.busy=false;
      document.querySelectorAll("#sheet-foot button").forEach(b=>b.disabled=false);
      showSheetError(error.message);
    }
  });
  document.getElementById("sheet-backdrop").classList.add("open");
}
async function runMonitorCheckNow(id,btn){
  if(btn) btn.disabled=true;
  try{
    const res=await post("/api/monitors/"+encodeURIComponent(id)+"/check");
    const r=res.result||{};
    toast(r.ok
      ? ("Check passed: HTTP "+(r.status_code||"OK")+" ("+r.latency_ms+" ms)")
      : ("Check failed: "+(r.error||"Error")+" ("+r.latency_ms+" ms)"), !r.ok);
    delete inflight.monitors;
    lastFetchAt.monitors=0;
    await fetchKey("monitors");
  }catch(error){
    toast(error.message,true);
    if(btn) btn.disabled=false;
  }
}
async function toggleMonitorState(id){
  try{
    const res=await post("/api/monitors/"+encodeURIComponent(id)+"/toggle");
    toast(res.monitor&&res.monitor.enabled?"Monitor resumed":"Monitor paused");
    delete inflight.monitors;
    lastFetchAt.monitors=0;
    await fetchKey("monitors");
  }catch(error){ toast(error.message,true); }
}
function confirmDeleteMonitor(id,name){
  openConfirm({
    title:"Delete monitor?",
    target:name,
    command:"DELETE monitor "+name+" (including check and hourly history)",
    warning:"This permanently removes the monitor and its stored uptime history from SQLite.",
    confirmLabel:"Delete monitor",
    danger:true,
    run:async()=>{
      try{
        await post("/api/monitors/"+encodeURIComponent(id)+"/delete");
        toast("Deleted monitor "+name);
        delete inflight.monitors;
        lastFetchAt.monitors=0;
        await fetchKey("monitors");
      }catch(error){ toast(error.message,true); }
    }
  });
}
document.addEventListener("mousemove",event=>{
  const tick=event.target.closest&&event.target.closest("[data-bar-mon]");
  if(!tick) return;
  const monId=tick.dataset.barMon, idx=Number(tick.dataset.barIdx);
  const mons=(cache.monitors&&cache.monitors.monitors)||[];
  const mon=mons.find(x=>x.id===monId);
  if(!mon||!mon.bars||!mon.bars[idx]) return;
  const bar=mon.bars[idx];
  const bsec=(cache.monitors.window&&cache.monitors.window.bucket_seconds)||3600;
  const statusLab=bar.status==="up"?"Operational":bar.status==="degraded"?"Degraded":
                  bar.status==="down"?"Down":"No data";
  let lines=[
    "<strong>"+esc(fmtBarWindow(bar,bsec))+"</strong>",
    "Status: <strong>"+statusLab+"</strong>"
  ];
  if(bar.total>0){
    lines.push("Uptime: <strong>"+fmtUptimePct(bar.uptime_pct)+"</strong> ("+bar.up+"/"+bar.total+" ok)");
    lines.push("Latency: avg <strong>"+bar.avg_ms+" ms</strong> · max "+bar.max_ms+" ms");
    if(bar.last_error) lines.push("Error: "+esc(bar.last_error));
  }
  const tip=document.getElementById("chart-tip");
  tip.innerHTML=lines.join("<br>");
  tip.style.display="block";
  tip.style.left=Math.min(window.innerWidth-230,event.clientX+14)+"px";
  tip.style.top=Math.max(10,event.clientY-72)+"px";
});
document.addEventListener("mouseout",event=>{
  if(event.target&&event.target.matches&&event.target.matches("[data-bar-mon]")){
    const tip=document.getElementById("chart-tip");
    if(tip) tip.style.display="none";
  }
});

/* ---------------- Deployments ---------------- */
function actionLabel(action){
  return action.replace("project.","Project ").replace("container.","Container ")
               .replace("monitor.","Monitor ").replace(/^login$/,"Sign in");
}
function resultBadge(result){
  const cls=result==="succeeded"?"good":result==="started"?"warn":
            result==="failed"||result==="locked-out"?"bad":"neutral";
  return '<span class="badge '+cls+'">'+esc(result.toUpperCase())+"</span>";
}
function renderDeployments(){
  const el=document.getElementById("view-deployments");
  const data=cache.deployments;
  let body="";
  if(data&&data.running_jobs&&data.running_jobs.length)
    body+='<div class="running-banner">Running now: '+
      data.running_jobs.map(j=>esc(j.action)+" on "+esc(j.project)).join(", ")+
      ': output streams in the job window when started from Projects.</div>';
  const entries=data?data.entries:[];
  if(!entries.length)
    body+='<div class="empty">No deployment history yet. Redeploy a project and it is recorded here.</div>';
  else
    body+='<div class="full-card timeline">'+entries.map(e=>
      '<div class="trow"><span class="when">'+esc(fmtWhen(e.timestamp))+"</span>"+
      '<span class="what"><strong>'+esc(actionLabel(e.action))+"</strong> "+
      '<span class="muted mono">'+esc(e.target)+"</span></span>"+
      resultBadge(e.result)+"</div>").join("")+"</div>";
  el.innerHTML=pageHead("Deployments")+
    '<div class="hero-title">Deployments</div>'+
    '<div class="hero-sub">History from the panel audit log, newest first. '+
    'Manual CLI deploys are not recorded here.</div>'+
    '<div class="toolbar"><span class="muted small">'+entries.length+' entr'+
    (entries.length===1?"y":"ies")+'</span><span class="spacer"></span>'+
    '<button data-refresh>Refresh</button></div>'+body;
  markUpdated();
}

/* ---------------- Logs ---------------- */
let openDropdown=null;
const CHEV_SVG='<svg class="cselect-chev" viewBox="0 0 24 24" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>';
const CHECK_SVG='<svg class="cselect-check" viewBox="0 0 24 24" aria-hidden="true"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>';
function stateTone(c){
  const s=stateLabel(c);
  return (s==="healthy"||s==="running")?"good":(s==="unhealthy"||s==="exited"||s==="dead")?"bad":"warn";
}
function closeDropdowns(){
  if(!openDropdown) return;
  openDropdown=null;
  document.querySelectorAll(".cselect.open").forEach(el=>{
    el.classList.remove("open");
    const b=el.querySelector(".cselect-btn");
    if(b) b.setAttribute("aria-expanded","false");
  });
}
function renderLogs(){
  const el=document.getElementById("view-logs");
  const containers=cache.containers?cache.containers.containers:[];
  if(!logSelection.id&&containers.length){
    const first=containers.find(c=>c.state==="running")||containers[0];
    logSelection.id=first.id; logSelection.name=first.name;
  }
  const active=containers.find(c=>c.id===logSelection.id)||containers[0]||null;
  if(active){ logSelection.id=active.id; logSelection.name=active.name; }
  const containerOpts=containers.map(c=>{
    const sel=c.id===logSelection.id;
    const tone=stateTone(c);
    return '<button type="button" class="cselect-opt'+(sel?" selected":"")+
      '" role="option" aria-selected="'+(sel?"true":"false")+
      '" data-log-pick-container="'+esc(c.id)+'" data-name="'+esc(c.name)+'">'+
      '<span class="sdot '+tone+'"></span>'+
      '<span class="cselect-opt-main"><span class="cselect-opt-title">'+esc(c.name)+'</span>'+
      '<span class="cselect-opt-sub">'+esc(c.image)+'</span></span>'+
      '<span class="badge '+tone+'">'+esc(stateLabel(c).toUpperCase())+'</span>'+
      (sel?CHECK_SVG:"")+
      '</button>';
  }).join("");
  const containerDropdown=
    '<div class="cselect cselect-container'+(openDropdown==="log-container"?" open":"")+'" data-cselect="log-container">'+
    '<button type="button" class="cselect-btn" data-cselect-toggle="log-container" aria-haspopup="listbox" aria-expanded="'+
    (openDropdown==="log-container"?"true":"false")+'" '+(containers.length?"":"disabled")+'>'+
    (active
      ? '<span class="sdot '+stateTone(active)+'"></span>'+
        '<span class="cselect-label">'+esc(active.name)+'</span>'+
        '<span class="cselect-meta">'+esc(stateLabel(active))+'</span>'
      : '<span class="cselect-label">No containers</span>')+
    CHEV_SVG+'</button>'+
    '<div class="cselect-menu" role="listbox" aria-label="Container">'+containerOpts+'</div></div>';

  const tailOpts=[100,200,500,1000].map(n=>{
    const sel=n===logSelection.tail;
    return '<button type="button" class="cselect-opt'+(sel?" selected":"")+
      '" role="option" aria-selected="'+(sel?"true":"false")+
      '" data-log-pick-tail="'+n+'">'+
      '<span class="cselect-opt-main"><span class="cselect-opt-title">Last '+n+' lines</span></span>'+
      (sel?CHECK_SVG:"")+'</button>';
  }).join("");
  const tailDropdown=
    '<div class="cselect cselect-tail'+(openDropdown==="log-tail"?" open":"")+'" data-cselect="log-tail">'+
    '<button type="button" class="cselect-btn" data-cselect-toggle="log-tail" aria-haspopup="listbox" aria-expanded="'+
    (openDropdown==="log-tail"?"true":"false")+'">'+
    '<span class="cselect-label">Last '+logSelection.tail+' lines</span>'+
    CHEV_SVG+'</button>'+
    '<div class="cselect-menu" role="listbox" aria-label="Line count">'+tailOpts+'</div></div>';

  el.innerHTML=pageHead("Logs")+
    '<div class="hero-title">Container Logs</div>'+
    '<div class="hero-sub">Tail of stdout and stderr from the Docker API.</div>'+
    (cache.containers&&cache.containers.error
      ? '<div class="error-box">'+esc(cache.containers.error)+"</div>" : "")+
    '<div class="toolbar">'+
    containerDropdown+tailDropdown+
    '<button data-log-refresh>Refresh</button>'+
    '<label class="toggle"><input type="checkbox" id="log-auto"'+
      (logSelection.auto?" checked":"")+'><span class="switch-track"></span>Auto-refresh 5s</label>'+
    '<span class="spacer"></span>'+
    '<button data-log-copy>Copy</button><button data-log-download>Download</button></div>'+
    (containers.length
      ? '<pre class="log-term" id="log-term">'+esc(logSelection.error||logSelection.text||"Loading…")+"</pre>"
      : '<div class="empty">No containers available.</div>');
  const term=document.getElementById("log-term");
  if(term) term.scrollTop=term.scrollHeight;
  const auto=document.getElementById("log-auto");
  if(auto) auto.addEventListener("change",()=>{ logSelection.auto=auto.checked; });
  markUpdated();
}
async function fetchLogs(){
  if(!logSelection.id) return;
  try{
    const r=await fetchWithTimeout("/api/containers/"+encodeURIComponent(logSelection.id)+
                        "/logs?tail="+logSelection.tail,{},15000);
    if(r.status===401){location.href="/";return;}
    if(!r.ok){
      const data=await r.json().catch(()=>({}));
      throw new Error(data.error||("HTTP "+r.status));
    }
    logSelection.text=await r.text();
    logSelection.error="";
  }catch(error){
    logSelection.error="Failed to load logs: "+error.message;
  }
  if(route==="logs") renderLogs();
}

/* ---------------- Settings ---------------- */
function renderSettings(){
  const el=document.getElementById("view-settings");
  const s=cache.settings, cur=cache.host?cache.host.current:null;
  if(!s){ el.innerHTML=pageHead("Settings")+'<div class="empty" style="margin-top:18px">Loading…</div>'; return; }
  const row=(k,v)=>'<div class="row"><span class="k">'+esc(k)+'</span><span class="v">'+v+"</span></div>";
  el.innerHTML=pageHead("Settings")+
    '<div class="hero-title">Settings</div>'+
    '<div class="hero-sub">Panel and server information. Values are read-only here; '+
    'change them in <span class="mono">/etc/oracle-panel.env</span> on the server.</div>'+
    '<div class="settings-grid">'+
    '<div class="card"><div class="card-head"><strong>Panel</strong></div><div class="kv" style="border-top:0;margin-top:8px">'+
      row("Version",esc(s.version))+
      row("Address",'<span class="mono">'+esc(location.host)+"</span>")+
      row("Bind",'<span class="mono">'+esc(s.bind)+":"+s.port+"</span>")+
      row("Projects root",'<span class="mono">'+esc(s.projects_root)+"</span>")+
      row("Audit log",'<span class="mono">'+esc(s.audit_log)+"</span>")+
      row("Monitors DB",'<span class="mono">'+esc(s.monitors_db||"-")+"</span>")+
      row("Public status",'<span class="mono">'+esc(s.public_listener||"/status")+"</span>")+
      row("Docker socket",'<span class="mono">'+esc(s.docker_socket)+"</span>")+
      row("Session length",s.session_ttl_hours+" hours")+
    "</div></div>"+
    '<div class="card"><div class="card-head"><strong>Server</strong></div><div class="kv" style="border-top:0;margin-top:8px">'+
      row("Hostname",esc(s.hostname))+
      row("Operating system",esc(s.os))+
      row("Architecture",esc(s.arch))+
      row("CPU",s.cpu_count+" vCPU")+
      row("Memory",fmtBytes(s.mem_total))+
      row("Uptime",fmtUptime(cur?cur.uptime_seconds:s.uptime_seconds))+
      row("Tailscale address",'<span class="mono">'+esc(location.hostname)+"</span>")+
    "</div></div></div>"+
    '<div class="settings-grid" style="margin-top:14px">'+
    '<div class="card"><div class="card-head"><strong>Appearance</strong></div>'+
    '<p class="muted small" style="margin:10px 0 0;line-height:1.5">Theme is stored in this browser and '+
    'follows your system preference on first visit.</p>'+
    '<div class="card-spacer"></div>'+
    '<div class="card-actions"><span class="actions"><button data-theme-set="light">Light</button>'+
    '<button data-theme-set="dark">Dark</button></span></div></div>'+
    '<div class="card"><div class="card-head"><strong>Session</strong></div>'+
    '<p class="muted small" style="margin:10px 0 0;line-height:1.5">Signed in as admin. '+
    'The panel is reachable only from your Tailscale network and every action is audit-logged.</p>'+
    '<div class="card-spacer"></div>'+
    '<div class="card-actions"><form method="post" action="/logout" style="margin:0">'+
    '<input type="hidden" name="csrf" value="'+CSRF+'">'+
    '<button type="submit" class="danger">Sign out</button></form></div></div></div>';
  markUpdated();
}

/* ---------------- Actions, modal, router ---------------- */
/* Confirmation modal for consequential actions. Start and Up stay
   one-click; redeploy, down, stop, and restart always ask first and
   show the exact command that will run. */
let pendingConfirm=null;
let confirmReturnFocus=null;
function openConfirm(opts){
  pendingConfirm=opts;
  confirmReturnFocus=document.activeElement;
  document.getElementById("confirm-title").textContent=opts.title;
  document.getElementById("confirm-text").innerHTML=
    'Target: <span class="target">'+esc(opts.target)+"</span>";
  document.getElementById("confirm-cmd").textContent=opts.command;
  const warn=document.getElementById("confirm-warn");
  warn.textContent=opts.warning||"";
  warn.style.display=opts.warning?"block":"none";
  const ok=document.getElementById("confirm-ok");
  ok.textContent=opts.confirmLabel||"Confirm";
  ok.className=opts.danger?"confirm-danger":"primary";
  document.getElementById("confirm-backdrop").classList.add("open");
  document.getElementById("confirm-cancel").focus();
}
function closeConfirm(){
  pendingConfirm=null;
  document.getElementById("confirm-backdrop").classList.remove("open");
  if(confirmReturnFocus&&confirmReturnFocus.focus) confirmReturnFocus.focus();
  confirmReturnFocus=null;
}
document.getElementById("confirm-cancel").addEventListener("click",closeConfirm);
document.getElementById("confirm-ok").addEventListener("click",()=>{
  const opts=pendingConfirm;
  closeConfirm();
  if(opts&&opts.run) opts.run();
});
document.getElementById("confirm-backdrop").addEventListener("click",event=>{
  if(event.target.id==="confirm-backdrop") closeConfirm();
});
document.addEventListener("keydown",event=>{
  const backdrop=document.getElementById("confirm-backdrop");
  if(!backdrop.classList.contains("open")) return;
  if(event.key==="Escape"){ event.preventDefault(); closeConfirm(); }
  if(event.key==="Tab"){
    const btns=[document.getElementById("confirm-cancel"),
                document.getElementById("confirm-ok")];
    const idx=btns.indexOf(document.activeElement);
    event.preventDefault();
    btns[(idx+(event.shiftKey?-1:1)+btns.length)%btns.length].focus();
  }
});
async function containerAction(id,action,name){
  const run=async()=>{
    try{
      await post("/api/containers/"+encodeURIComponent(id)+"/"+action);
      toast(name+": "+action+" done");
      await refreshActive();
    }catch(error){ toast(error.message,true); }
  };
  if(action==="stop"||action==="restart"){
    openConfirm({
      title:(action==="stop"?"Stop":"Restart")+" container?",
      target:name,
      command:"docker "+action+" "+name,
      warning:action==="stop"
        ? "The container stops immediately. Services depending on it will be unavailable until it is started again."
        : "The container restarts now. Expect a short interruption while it comes back up.",
      confirmLabel:action==="stop"?"Stop container":"Restart container",
      danger:action==="stop",
      run:run
    });
    return;
  }
  run();
}
async function projectAction(key,action,name,path){
  const run=async()=>{
    try{
      const data=await post("/api/projects/"+encodeURIComponent(key)+"/"+action);
      openModal(name+": "+action,"Job started…");
      pollJob(data.job_id);
    }catch(error){ toast(error.message,true); }
  };
  const where=path?" (in ~/srv/"+path+")":"";
  if(action==="git-deploy"){
    openConfirm({
      title:"Git pull & redeploy project?",
      target:name,
      command:"git pull --ff-only && docker compose pull && docker compose up -d"+where,
      warning:"Pulls fast-forward updates from Git, pulls updated images, and recreates containers. Expect a short interruption while services restart.",
      confirmLabel:"Pull & Deploy",
      danger:false,
      run:run
    });
    return;
  }
  if(action==="redeploy"){
    openConfirm({
      title:"Redeploy project?",
      target:name,
      command:"docker compose pull && docker compose up -d"+where,
      warning:"Containers are recreated with the pulled images. Expect a short interruption for this project while services restart.",
      confirmLabel:"Redeploy now",
      danger:false,
      run:run
    });
    return;
  }
  if(action==="down"){
    openConfirm({
      title:"Stop project?",
      target:name,
      command:"docker compose down"+where,
      warning:"All containers in this project stop and are removed. Named volumes and data stay on disk. The project stays down until you start it again.",
      confirmLabel:"Stop project",
      danger:true,
      run:run
    });
    return;
  }
  run();
}
async function pollJob(jobId){
  try{
    const job=await api("/api/jobs/"+encodeURIComponent(jobId));
    const body=document.getElementById("modal-body");
    body.textContent=job.output.join("\\n")||"Running…";
    body.scrollTop=body.scrollHeight;
    if(job.status==="running"){
      setTimeout(()=>pollJob(jobId),1500);
    }else{
      toast("Job "+job.status,job.status!=="succeeded");
      refreshActive();
    }
  }catch(error){ toast(error.message,true); }
}
async function showLogsModal(id,name){
  openModal(name+": logs (last 200 lines)","Loading…");
  try{
    const r=await fetchWithTimeout("/api/containers/"+encodeURIComponent(id)+"/logs?tail=200",{},15000);
    if(!r.ok) throw new Error("HTTP "+r.status);
    const body=document.getElementById("modal-body");
    body.textContent=(await r.text())||"(no log output)";
    body.scrollTop=body.scrollHeight;
  }catch(error){
    document.getElementById("modal-body").textContent=
      "Failed to load logs: "+error.message;
  }
}
function openModal(title,body){
  document.getElementById("modal-title").textContent=title;
  document.getElementById("modal-body").textContent=body;
  document.getElementById("modal-backdrop").classList.add("open");
}
function closeModal(){
  document.getElementById("modal-backdrop").classList.remove("open");
}
document.getElementById("modal-close").addEventListener("click",closeModal);
document.getElementById("modal-backdrop").addEventListener("click",event=>{
  if(event.target.id==="modal-backdrop") closeModal();
});
document.addEventListener("keydown",event=>{
  if(event.key==="Escape"){ closeModal(); closeSheet(); closeDropdowns(); }
});
document.addEventListener("click",event=>{
  const ddToggle=event.target.closest("[data-cselect-toggle]");
  if(ddToggle){
    const name=ddToggle.dataset.cselectToggle;
    const next=openDropdown===name?null:name;
    closeDropdowns();
    if(next){
      openDropdown=next;
      const box=document.querySelector('[data-cselect="'+next+'"]');
      if(box){
        box.classList.add("open");
        ddToggle.setAttribute("aria-expanded","true");
      }
    }
    return;
  }
  const pickContainer=event.target.closest("[data-log-pick-container]");
  if(pickContainer){
    logSelection.id=pickContainer.dataset.logPickContainer;
    logSelection.name=pickContainer.dataset.name||"";
    closeDropdowns();
    renderLogs();
    fetchLogs();
    return;
  }
  const pickTail=event.target.closest("[data-log-pick-tail]");
  if(pickTail){
    logSelection.tail=Number(pickTail.dataset.logPickTail)||200;
    closeDropdowns();
    renderLogs();
    fetchLogs();
    return;
  }
  if(!event.target.closest(".cselect")) closeDropdowns();
  const sheetTab=event.target.closest("[data-sheet-tab]");
  if(sheetTab&&sheetState.mode==="new"){
    sheetState.tab=sheetTab.dataset.sheetTab;
    renderNewProjectSheet();
    return;
  }
  if(event.target.closest("[data-project-new]")){ openNewProjectModal("compose"); return; }
  const pe=event.target.closest("[data-project-edit]");
  if(pe){ openEditProjectModal(pe.dataset.projectEdit); return; }
  if(event.target.closest("[data-mon-new]")){ openMonitorSheet(null); return; }
  if(event.target.closest("[data-mon-pub-settings]")){ openPublicSettingsSheet(); return; }
  const monMode=event.target.closest("[data-mon-mode]");
  if(monMode){ setMonitorMode(monMode.dataset.monMode); return; }
  const monStep=event.target.closest("[data-mon-day-step]");
  if(monStep){
    const today=todayIsoLocal();
    const base=monitorFilter.mode==="date"?monitorFilter.date:
               monitorFilter.mode==="yesterday"?shiftIsoDate(today,-1):today;
    const next=shiftIsoDate(base,Number(monStep.dataset.monDayStep)||0);
    if(next<=today) setMonitorMode("date",next);
    return;
  }
  const monStatus=event.target.closest("[data-mon-status]");
  if(monStatus){ monitorFilter.status=monStatus.dataset.monStatus; renderMonitors(); return; }
  const monCheck=event.target.closest("[data-mon-check]");
  if(monCheck){ runMonitorCheckNow(monCheck.dataset.monCheck,monCheck); return; }
  const monToggle=event.target.closest("[data-mon-toggle]");
  if(monToggle){ toggleMonitorState(monToggle.dataset.monToggle); return; }
  const monEdit=event.target.closest("[data-mon-edit]");
  if(monEdit){
    const found=((cache.monitors&&cache.monitors.monitors)||[]).find(x=>x.id===monEdit.dataset.monEdit);
    if(found) openMonitorSheet(found);
    return;
  }
  const monDel=event.target.closest("[data-mon-delete]");
  if(monDel){ confirmDeleteMonitor(monDel.dataset.monDelete,monDel.dataset.name||"monitor"); return; }
  const rangeBtn=event.target.closest("[data-range]");
  if(rangeBtn){
    historyRange=Number(rangeBtn.dataset.range);
    try{localStorage.setItem("panel-range",String(historyRange));}catch(e){}
    renderRoute();  // re-slice cached series locally, no fetch
    return;
  }
  const themeBtn=event.target.closest("[data-theme-set]");
  if(themeBtn){
    document.documentElement.dataset.theme=themeBtn.dataset.themeSet;
    try{localStorage.setItem("panel-theme",themeBtn.dataset.themeSet);}catch(e){}
    applyThemeButtons();
    renderRoute();
    return;
  }
  const goto=event.target.closest("[data-goto]");
  if(goto){ location.hash="#/"+goto.dataset.goto; return; }
  const ca=event.target.closest("[data-container-action]");
  if(ca){ containerAction(ca.dataset.id,ca.dataset.containerAction,ca.dataset.name); return; }
  const pa=event.target.closest("[data-project-action]");
  if(pa){ projectAction(pa.dataset.key,pa.dataset.projectAction,pa.dataset.name,pa.dataset.path); return; }
  const lg=event.target.closest("[data-logs]");
  if(lg){ showLogsModal(lg.dataset.logs,lg.dataset.name); return; }
  if(event.target.closest("[data-refresh]")){ refreshActive(); return; }
  if(event.target.closest("[data-log-refresh]")){ fetchLogs(); return; }
  if(event.target.closest("[data-log-copy]")){
    const text=logSelection.text||"";
    if(navigator.clipboard&&navigator.clipboard.writeText)
      navigator.clipboard.writeText(text).then(
        ()=>toast("Logs copied"),()=>toast("Copy failed",true));
    else toast("Clipboard unavailable in this browser",true);
    return;
  }
  if(event.target.closest("[data-log-download]")){
    const blob=new Blob([logSelection.text||""],{type:"text/plain"});
    const a=document.createElement("a");
    a.href=URL.createObjectURL(blob);
    a.download=(logSelection.name||"container")+"-logs.txt";
    a.click(); URL.revokeObjectURL(a.href);
  }
});

const RENDERERS={dashboard:renderDashboard,containers:renderContainers,
                 projects:renderProjects,monitors:renderMonitors,deployments:renderDeployments,
                 logs:renderLogs,settings:renderSettings};
const ENDPOINTS={host:"/api/host",containers:"/api/containers",projects:"/api/projects",
                 storage:"/api/storage",deployments:"/api/deployments",settings:"/api/settings",
                 history:"/api/history?range=1h",monitors:monitorsEndpoint};
const ROUTE_DATA={dashboard:["host","containers","projects","storage","history","monitors"],
                  containers:["containers","host","history"],projects:["projects","containers","host"],
                  monitors:["monitors","host"],deployments:["deployments","host"],logs:["containers","host"],
                  settings:["settings","host"]};
let inflight={};
function fetchKey(key){
  if(inflight[key]) return inflight[key];
  const ep=typeof ENDPOINTS[key]==="function"?ENDPOINTS[key]():ENDPOINTS[key];
  inflight[key]=api(ep)
    .then(data=>{cache[key]=data;delete loadErrors[key];lastDataAt=Date.now();return data;})
    .catch(error=>{loadErrors[key]=error.message||String(error);throw error;})
    .finally(()=>{
      delete inflight[key];
      loadSettled[key]=true;
      // Render immediately with whatever has arrived; never wait for
      // the slowest endpoint to paint the dashboard.
      if((ROUTE_DATA[route]||[]).includes(key)) renderRoute();
    });
  return inflight[key];
}
function renderRoute(){
  // Instant render from memory; never wait for the network to switch views.
  try{
    if(cache.host) updateSidebar(cache.host.current);
    const searchFocused=document.activeElement&&(document.activeElement.id==="container-search"||document.activeElement.id==="mon-search");
    const logMenuOpen=route==="logs"&&Boolean(openDropdown);
    if(!((route==="containers"||route==="monitors")&&searchFocused)&&!logMenuOpen) RENDERERS[route]();
  }catch(error){
    console.error("render failed",error);
    const el=document.getElementById("view-"+route);
    if(el&&!el.innerHTML.trim())
      el.innerHTML='<div class="error-box">Rendering failed: '+esc(error.message||error)+
        '. Data will retry on the next refresh.</div>';
  }
  applyThemeButtons();
}
async function loadForRoute(){
  const keys=ROUTE_DATA[route]||[];
  // Fire all requests; each one re-renders on arrival (see fetchKey).
  // Host first so the dashboard paints real numbers immediately.
  const ordered=[...keys].sort((a,b)=>(a==="host"?-1:b==="host"?1:0));
  await Promise.allSettled(ordered.map(k=>fetchKey(k)));
  renderRoute();
  if(route==="logs"&&logSelection.id&&!logSelection.text) fetchLogs();
}
async function refreshActive(){
  try{ await loadForRoute(); }
  catch(error){ toast(error.message,true); }
}
function prefetchAll(){
  // Warm every view's data in the background after first paint.
  Object.keys(ENDPOINTS).forEach((key,i)=>
    setTimeout(()=>fetchKey(key).catch(()=>null),300+i*250));
}
function applyRoute(){
  const name=(location.hash.replace(/^#\\//,"")||"dashboard").split("?")[0];
  route=ROUTES.includes(name)?name:"dashboard";
  document.title="Oracle Panel: "+TITLES[route];
  document.querySelectorAll("#main-nav a").forEach(a=>
    a.classList.toggle("active",a.dataset.route===route));
  ROUTES.forEach(r=>
    document.getElementById("view-"+r).classList.toggle("active",r===route));
  renderRoute();      // instant, from memory
  refreshActive();    // then update in the background
}
window.addEventListener("hashchange",applyRoute);
let resizeTimer=null;
window.addEventListener("resize",()=>{
  clearTimeout(resizeTimer);
  resizeTimer=setTimeout(()=>{
    if(route==="dashboard") drawDashboardCharts();
    else if(route==="containers"&&cache.containers) drawContainerCharts(cache.containers.containers||[]);
    else if(route==="monitors"&&cache.monitors) drawMonitorCharts(cache.monitors.monitors||[]);
  },120);
});
if(!location.hash) history.replaceState(null,"","#/dashboard");
applyRoute();
prefetchAll();
// Refresh scheduler: one cycle at a time, per-key due times, paused
// while the tab is hidden. Never leaves perpetual in-flight requests,
// so the browser tab spinner can settle.
const REFRESH_MS={host:5000,containers:10000,projects:15000,storage:30000,
                  history:15000,monitors:15000,deployments:10000,settings:60000};
let refreshBusy=false;
let lastFetchAt={};
async function refreshCycle(){
  if(refreshBusy||document.hidden) return;
  refreshBusy=true;
  try{
    if(route==="logs"){
      if(logSelection.auto) await fetchLogs();
      return;
    }
    const now=Date.now();
    const due=(ROUTE_DATA[route]||[]).filter(k=>
      !cache[k]||now-(lastFetchAt[k]||0)>=(REFRESH_MS[k]||10000));
    due.forEach(k=>{lastFetchAt[k]=now;});
    await Promise.allSettled(due.map(k=>fetchKey(k)));
    if(due.length) renderRoute();
  }finally{ refreshBusy=false; }
}
function scheduleRefresh(){
  refreshTimer=setTimeout(async()=>{
    markUpdated();  // flips to Data delayed if fetches stop landing
    await refreshCycle();
    scheduleRefresh();
  },1000);
}
scheduleRefresh();
document.addEventListener("visibilitychange",()=>{
  if(!document.hidden){ markUpdated(); refreshCycle(); }
});

</script>
</body></html>
"""

PUBLIC_DISABLED_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Status Page Unavailable</title>
<link rel="icon" href="/favicon.ico" type="image/svg+xml">
<style>
  :root{--bg:#f4f6f8;--card:#fff;--border:#e1e7ee;--text:#17233b;--muted:#6b778c;
        --font:-apple-system,BlinkMacSystemFont,"SF Pro Text","SF Pro Display",system-ui,sans-serif}
  @media (prefers-color-scheme:dark){:root{--bg:#0b0f14;--card:#10161f;--border:#1e2936;--text:#e8eef4;--muted:#7d8b9a}}
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);
       color:var(--text);font-family:var(--font);padding:20px}
  .box{background:var(--card);border:1px solid var(--border);border-radius:14px;
       padding:28px 30px;max-width:420px;width:100%;text-align:center}
  h1{font-size:18px;margin:0 0 8px}
  p{margin:0;color:var(--muted);font-size:14px;line-height:1.5}
</style></head><body>
<div class="box">
  <h1>Public status page is disabled</h1>
  <p>The administrator has turned off public status access for this server.</p>
</div>
</body></html>
"""

PUBLIC_STATUS_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>API Status</title>
<link rel="icon" href="/favicon.ico" type="image/svg+xml">
<script>
(function(){try{var t=localStorage.getItem("panel-theme");
if(t!=="dark"&&t!=="light")t=matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light";
document.documentElement.dataset.theme=t;}catch(e){document.documentElement.dataset.theme="light";}})();
</script>
<style>
  :root{--bg:#f4f6f8;--card:#fff;--border:#e1e7ee;--line:#edf0f4;--text:#17233b;
        --muted:#8a94a6;--muted2:#5b6b7f;--navy:#17233b;--blue:#3b82f6;--cyan:#5bc8d8;
        --green:#1d9d4e;--green-bg:#e4f6e9;--green-border:#b9e4c5;
        --amber:#d97706;--amber-bg:#fdf0dc;--amber-border:#f4d5a6;
        --red:#dc2626;--red-bg:#fdecec;--red-border:#f5bcbc;--orange:#f59e0b;
        --hover:#f0f3f7;--chip:#eef1f5;--strip:#f7f9fb;--track:#edf0f4;--input-border:#dde3ea;
        --font-sans:-apple-system,BlinkMacSystemFont,"SF Pro Text","SF Pro Display","Helvetica Neue",system-ui,"Segoe UI",sans-serif;
        --font-display:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","Helvetica Neue",system-ui,"Segoe UI",sans-serif}
  [data-theme="dark"]{--bg:#0b0f14;--card:#10161f;--border:#1e2936;--line:#1c2634;
        --text:#e8eef4;--muted:#7d8b9a;--muted2:#a7b4c2;--navy:#2f81f7;
        --green:#3fb950;--green-bg:#12351c;--green-border:#1f542d;
        --amber:#e3a008;--amber-bg:#3a2f10;--amber-border:#5e4a18;
        --red:#ff7b72;--red-bg:#3d1d1d;--red-border:#6e2c2c;
        --hover:#161e29;--chip:#1a2330;--strip:#0e141c;--track:#1a2330;--input-border:#26303d}
  *{box-sizing:border-box}
  html,body{overflow-x:clip}
  body{margin:0;min-height:100vh;background:var(--bg);color:var(--text);
       font-family:var(--font-sans);font-size:14px;
       -webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}
  .wrap{max-width:980px;margin:0 auto;padding:28px 20px 56px}
  .topbar{display:flex;align-items:center;gap:14px;flex-wrap:wrap;margin-bottom:20px}
  .brand{display:flex;align-items:center;gap:12px;min-width:0;flex:1}
  .logo{width:36px;height:36px;flex:0 0 36px;border-radius:10px;background:var(--navy);color:#fff;
        display:grid;place-items:center;font-family:var(--font-display);font-weight:700;font-size:17px;position:relative}
  .logo::after{content:"";position:absolute;right:4px;bottom:4px;width:8px;height:8px;
        border-radius:2.5px;background:var(--cyan)}
  .brand h1{font-family:var(--font-display);font-size:21px;font-weight:700;letter-spacing:-.02em;margin:0;line-height:1.2}
  .brand p{color:var(--muted);font-size:13px;margin:3px 0 0;line-height:1.4}
  .top-actions{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
  .updated{font-size:12.5px;color:var(--muted);font-variant-numeric:tabular-nums;display:inline-flex;align-items:center;gap:7px}
  .dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--green)}
  .dot.warn{background:var(--orange)}
  .dot.bad{background:var(--red)}
  button{font-family:inherit;background:var(--card);border:1px solid var(--input-border);color:var(--text);
         border-radius:9px;padding:7px 12px;font-size:13px;font-weight:600;cursor:pointer}
  button:hover:not(:disabled){border-color:var(--muted);background:var(--hover)}
  button:disabled{opacity:.45;cursor:default}
  .banner{display:flex;align-items:center;gap:14px;flex-wrap:wrap;padding:16px 20px;
          border-radius:14px;border:1px solid var(--border);background:var(--card);margin-bottom:18px}
  .banner.good{background:var(--green-bg);border-color:var(--green-border)}
  .banner.warn{background:var(--amber-bg);border-color:var(--amber-border)}
  .banner.bad{background:var(--red-bg);border-color:var(--red-border)}
  .banner-dot{width:11px;height:11px;border-radius:50%;flex:0 0 11px;background:var(--muted)}
  .banner.good .banner-dot{background:var(--green)}
  .banner.warn .banner-dot{background:var(--amber)}
  .banner.bad .banner-dot{background:var(--red)}
  .banner-title{font-family:var(--font-display);font-size:16.5px;font-weight:700;letter-spacing:-.01em}
  .banner.good .banner-title{color:var(--green)}
  .banner.warn .banner-title{color:var(--amber)}
  .banner.bad .banner-title{color:var(--red)}
  .banner-meta{margin-left:auto;display:flex;gap:16px;flex-wrap:wrap;font-size:13px;color:var(--muted2);font-variant-numeric:tabular-nums}
  .banner-meta strong{color:var(--text)}
  .controls{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:16px}
  .controls .spacer{flex:1}
  .range-switch{display:inline-flex;background:var(--chip);border-radius:9px;padding:3px;gap:2px}
  .range-switch button{border:0;background:transparent;padding:5px 11px;border-radius:7px;
        font-size:12.5px;color:var(--muted2)}
  .range-switch button.on{background:var(--card);color:var(--text);font-weight:700;
        box-shadow:0 1px 4px rgba(23,35,59,.10)}
  .day-picker{display:inline-flex;align-items:center;gap:2px;background:var(--card);
        border:1px solid var(--input-border);border-radius:9px;padding:2px 4px}
  .day-picker button{border:0;background:transparent;padding:4px 8px;min-height:28px;font-size:13px;border-radius:6px;line-height:1}
  .day-picker button:hover:not(:disabled){background:var(--hover)}
  .day-picker input[type=date]{border:0;background:transparent;padding:4px 6px;font-family:inherit;
        font-size:13px;font-variant-numeric:tabular-nums;min-height:28px;color:var(--text)}
  .day-picker input[type=date]:focus{outline:none}
  .group-title{font-size:11.5px;font-weight:700;letter-spacing:.07em;text-transform:uppercase;
        color:var(--muted);margin:18px 2px 8px}
  .mon-list{display:grid;gap:12px}
  .card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:16px 18px}
  .card-head{display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-height:26px}
  .card-head strong{font-size:15px;font-weight:600;letter-spacing:-.01em}
  .card-head .spacer{flex:1}
  .sdot{width:8px;height:8px;border-radius:50%;flex:0 0 8px;display:inline-block}
  .sdot.good{background:var(--green)} .sdot.warn{background:var(--amber)} .sdot.bad{background:var(--red)}
  .chip{background:var(--chip);color:var(--muted2);border-radius:6px;padding:3px 8px;
        font-size:12px;font-weight:500;font-variant-numeric:tabular-nums;white-space:nowrap}
  .badge{border-radius:6px;padding:2px 8px;font-size:11px;font-weight:700;letter-spacing:.02em;white-space:nowrap}
  .badge.good{background:var(--green-bg);color:var(--green)}
  .badge.warn{background:var(--amber-bg);color:var(--amber)}
  .badge.bad{background:var(--red-bg);color:var(--red)}
  .badge.neutral{background:var(--chip);color:var(--muted2)}
  .mon-url{color:var(--muted);font-size:12px;margin-top:3px;word-break:break-all;font-variant-numeric:tabular-nums}
  .metric-row{display:flex;align-items:center;gap:14px;min-height:38px;margin:10px 0 4px}
  .uptime-big{font-family:var(--font-display);font-size:28px;font-weight:700;letter-spacing:-.025em;
        line-height:1;font-variant-numeric:tabular-nums;min-width:86px;flex-shrink:0}
  .uptime-ticks{display:flex;gap:2.5px;flex:1 1 0;min-width:0;max-width:100%;padding:2px 0;align-items:center}
  .uptime-ticks.dense{gap:1.5px}
  .uptime-ticks i{display:block;flex:1 1 0;min-width:0;height:24px;padding:0;margin:0;border:0;
        border-radius:2px;background:var(--track);cursor:pointer;transition:transform .1s ease,opacity .1s ease}
  .uptime-ticks i:hover{transform:scaleY(1.14);opacity:.9}
  .uptime-ticks i.bar-up{background:#22c55e}
  .uptime-ticks i.bar-degraded{background:var(--orange)}
  .uptime-ticks i.bar-down{background:var(--red)}
  .uptime-ticks i.bar-empty{background:var(--track)}
  .uptime-axis{display:flex;align-items:center;justify-content:space-between;color:var(--muted);
        font-size:11px;margin-top:4px;font-variant-numeric:tabular-nums}
  .chart-wrap{margin-top:10px}
  canvas.ts{width:100%;height:72px;display:block}
  .stats-row{display:flex;gap:18px;flex-wrap:wrap;margin-top:10px;padding-top:10px;
        border-top:1px solid var(--line);font-size:12.5px;color:var(--muted);font-variant-numeric:tabular-nums}
  .stats-row strong{color:var(--text);font-weight:600}
  .inc-card{margin-top:18px}
  .trow{display:flex;gap:14px;padding:10px 0;border-bottom:1px solid var(--line);align-items:center;flex-wrap:wrap}
  .trow:last-child{border-bottom:0}
  .trow .when{color:var(--muted);font-size:12.5px;min-width:130px;font-variant-numeric:tabular-nums}
  .trow .what{flex:1;min-width:180px}
  .empty{color:var(--muted);padding:32px 18px;text-align:center;background:var(--card);
        border:1px solid var(--border);border-radius:14px}
  .error-box{background:var(--red-bg);border:1px solid var(--red-border);color:var(--red);
        border-radius:12px;padding:14px 16px;margin-bottom:16px}
  footer{margin-top:28px;text-align:center;color:var(--muted);font-size:12px}
  #tip{position:fixed;pointer-events:none;background:#17233b;color:#fff;border-radius:8px;
       padding:7px 10px;font-size:12px;font-variant-numeric:tabular-nums;display:none;z-index:50;
       white-space:nowrap;box-shadow:0 6px 20px rgba(23,35,59,.28)}
  [data-theme="dark"] #tip{background:#e8eef4;color:#17233b}
  @media(max-width:640px){
    .wrap{padding:18px 14px 40px}
    .uptime-big{font-size:22px;min-width:70px}
    .uptime-ticks{gap:2px}
    .uptime-ticks.dense{gap:1px}
    .banner-meta{margin-left:0;width:100%}
    .day-picker{flex:1;justify-content:space-between}
  }
</style></head><body>
<div class="wrap">
  <div class="topbar">
    <div class="brand">
      <span class="logo">O</span>
      <div style="min-width:0">
        <h1 id="page-title">API Status</h1>
        <p id="page-desc">Live availability and hourly uptime status for monitored services.</p>
      </div>
    </div>
    <div class="top-actions">
      <span class="updated"><span class="dot" id="conn-dot"></span><span id="conn-text">Loading…</span></span>
      <button type="button" id="theme-btn">Dark</button>
    </div>
  </div>
  <div id="banner-slot"></div>
  <div class="controls" id="controls-slot"></div>
  <div id="content-slot"><div class="empty">Loading status…</div></div>
  <div id="incidents-slot"></div>
  <footer>Oracle Panel Status · Auto-refreshes every 30s</footer>
</div>
<div id="tip"></div>
<script>
let statusData=null;
let filter={mode:"24h",date:todayIsoLocal()};
function esc(v){
  return String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function todayIsoLocal(){
  const d=new Date();
  return d.getFullYear()+"-"+String(d.getMonth()+1).padStart(2,"0")+"-"+String(d.getDate()).padStart(2,"0");
}
function shiftIsoDate(iso,delta){
  const p=String(iso||todayIsoLocal()).split("-").map(Number);
  const d=new Date(p[0],(p[1]||1)-1,(p[2]||1)+delta);
  return d.getFullYear()+"-"+String(d.getMonth()+1).padStart(2,"0")+"-"+String(d.getDate()).padStart(2,"0");
}
function localMidnightEpoch(iso){
  const p=String(iso||todayIsoLocal()).split("-").map(Number);
  return Math.floor(new Date(p[0],(p[1]||1)-1,p[2]||1,0,0,0,0).getTime()/1000);
}
function fmtShortDate(iso){
  const p=String(iso||todayIsoLocal()).split("-").map(Number);
  return new Date(p[0],(p[1]||1)-1,p[2]||1).toLocaleDateString([],{day:"numeric",month:"short",year:"numeric"});
}
function fmtUptimePct(v){
  if(v===null||v===undefined) return "--";
  const n=Number(v);
  if(n>=100) return "100%";
  if(n<=0) return "0%";
  return n.toFixed(n>=99?2:1)+"%";
}
function fmtWhen(ms){
  const d=new Date(ms); if(isNaN(d)) return "";
  return d.toLocaleString([],{day:"2-digit",month:"short",hour:"2-digit",minute:"2-digit"});
}
function fmtBarWindow(bar,bsec){
  const a=new Date(bar.start*1000), b=new Date(bar.end*1000);
  if(bsec>=86400) return a.toLocaleDateString([],{day:"numeric",month:"short",year:"numeric"});
  const t1=a.toLocaleTimeString([],{hour:"2-digit",minute:"2-digit",hour12:false});
  const t2=b.toLocaleTimeString([],{hour:"2-digit",minute:"2-digit",hour12:false});
  return t1+" - "+t2+" · "+a.toLocaleDateString([],{day:"numeric",month:"short"});
}
function computeWindow(){
  const nowHour=Math.floor(Date.now()/3600000)*3600;
  const today=todayIsoLocal();
  const m=filter.mode;
  if(m==="today"){
    const s=localMidnightEpoch(today);
    return {start:s,end:s+86400,bucket:3600,left:"00:00",mid:"Today · Hourly",right:"23:00",date:today};
  }
  if(m==="yesterday"){
    const y=shiftIsoDate(today,-1), s=localMidnightEpoch(y);
    return {start:s,end:s+86400,bucket:3600,left:"00:00",mid:"Yesterday · Hourly",right:"23:00",date:y};
  }
  if(m==="date"){
    const iso=filter.date||today, s=localMidnightEpoch(iso);
    return {start:s,end:s+86400,bucket:3600,left:"00:00",mid:fmtShortDate(iso)+" · Hourly",right:"23:00",date:iso};
  }
  if(m==="3d"){
    const e=nowHour+3600;
    return {start:e-72*3600,end:e,bucket:3600,left:"72h ago",mid:"Hourly · 3 days",right:"Now",date:today};
  }
  if(m==="7d"){
    const e=nowHour+3600;
    return {start:e-7*86400,end:e,bucket:21600,left:"7d ago",mid:"6h blocks · 7 days",right:"Now",date:today};
  }
  if(m==="30d"){
    const e=localMidnightEpoch(today)+86400;
    return {start:e-30*86400,end:e,bucket:86400,left:"30d ago",mid:"Daily · 30 days",right:"Today",date:today};
  }
  const e=nowHour+3600;
  return {start:e-24*3600,end:e,bucket:3600,left:"24h ago",mid:"Hourly · 24h",right:"Now",date:today};
}
function syncThemeBtn(){
  const cur=document.documentElement.dataset.theme||"light";
  document.getElementById("theme-btn").textContent=cur==="dark"?"Light":"Dark";
}
document.getElementById("theme-btn").addEventListener("click",()=>{
  const next=(document.documentElement.dataset.theme==="dark")?"light":"dark";
  document.documentElement.dataset.theme=next;
  try{localStorage.setItem("panel-theme",next);}catch(e){}
  syncThemeBtn();
  renderAll();
});
syncThemeBtn();

function drawSparkline(canvasId,points,color){
  const c=document.getElementById(canvasId); if(!c) return;
  const dpr=window.devicePixelRatio||1, w=c.clientWidth||300, h=c.clientHeight||72;
  c.width=w*dpr; c.height=h*dpr;
  const ctx=c.getContext("2d"); ctx.scale(dpr,dpr);
  const dark=document.documentElement.dataset.theme==="dark";
  ctx.clearRect(0,0,w,h);
  ctx.strokeStyle=dark?"#1c2634":"#edf0f4"; ctx.lineWidth=1;
  [0.25,0.6,0.9].forEach(f=>{ctx.beginPath();ctx.moveTo(0,h*f);ctx.lineTo(w,h*f);ctx.stroke();});
  if(!points||points.length<2){
    ctx.fillStyle=dark?"#7d8b9a":"#8a94a6";
    ctx.font='11.5px -apple-system,BlinkMacSystemFont,"SF Pro Text",system-ui,sans-serif';
    ctx.fillText("Not enough data points in this window",6,h/2+4);
    return;
  }
  const t0=points[0][0], t1=points[points.length-1][0];
  let vmax=Math.max(...points.map(p=>p[1])); vmax=vmax>0?vmax*1.15:1;
  const X=t=>4+(w-8)*(t1>t0?(t-t0)/(t1-t0):0.5);
  const Y=v=>h-4-(h-14)*Math.min(1,v/vmax);
  ctx.beginPath();
  points.forEach((p,i)=>{ const x=X(p[0]),y=Y(p[1]); i?ctx.lineTo(x,y):ctx.moveTo(x,y); });
  ctx.lineTo(X(points[points.length-1][0]),h-4);
  ctx.lineTo(X(points[0][0]),h-4); ctx.closePath();
  ctx.fillStyle=color+(dark?"1c":"14"); ctx.fill();
  ctx.beginPath();
  points.forEach((p,i)=>{ const x=X(p[0]),y=Y(p[1]); i?ctx.lineTo(x,y):ctx.moveTo(x,y); });
  ctx.strokeStyle=color; ctx.lineWidth=2; ctx.lineJoin="round"; ctx.stroke();
}

function renderControls(){
  const today=todayIsoLocal();
  const activeDate=filter.mode==="date"?filter.date:
                   filter.mode==="yesterday"?shiftIsoDate(today,-1):today;
  const presets=[["24h","24h"],["today","Today"],["yesterday","Yesterday"],["3d","3d"],["7d","7d"],["30d","30d"]];
  document.getElementById("controls-slot").innerHTML=
    '<span class="range-switch" role="group" aria-label="Time range">'+
    presets.map(([v,lab])=>'<button type="button" data-mode="'+v+'" class="'+(filter.mode===v?"on":"")+'">'+lab+'</button>').join("")+
    '</span>'+
    '<span class="day-picker" aria-label="Filter by day">'+
    '<button type="button" data-day-step="-1" title="Previous day">&lsaquo;</button>'+
    '<input type="date" id="pub-date" value="'+esc(activeDate)+'" max="'+esc(today)+'" aria-label="Pick date">'+
    '<button type="button" data-day-step="1" title="Next day"'+(activeDate>=today?" disabled":"")+'>&rsaquo;</button>'+
    '</span>'+
    '<span class="spacer"></span>'+
    '<button type="button" id="pub-refresh">Refresh</button>';
  document.getElementById("pub-date").addEventListener("change",e=>{
    if(e.target.value){ filter.mode="date"; filter.date=e.target.value; loadStatus(); }
  });
  document.getElementById("pub-refresh").addEventListener("click",loadStatus);
}

function renderAll(){
  renderControls();
  if(!statusData) return;
  const page=statusData.page||{};
  const title=page.title||"API Status";
  document.title=title;
  document.getElementById("page-title").textContent=title;
  document.getElementById("page-desc").textContent=page.description||"";

  const sum=statusData.summary||{total:0,up:0,down:0,paused:0,pending:0,overall_uptime_pct:null,avg_latency_ms:null};
  const win=computeWindow();
  let bCls="", bTitle="No public services configured";
  if(sum.total>0){
    if(sum.down===0&&sum.up>0){ bCls="good"; bTitle="All Systems Operational"; }
    else if(sum.down>0&&sum.up>0){ bCls="warn"; bTitle="Partial System Outage"; }
    else if(sum.down>0&&sum.up===0){ bCls="bad"; bTitle="Major Service Outage"; }
    else { bCls=""; bTitle="Monitoring Active"; }
  }
  document.getElementById("banner-slot").innerHTML=
    '<div class="banner '+bCls+'"><span class="banner-dot"></span>'+
    '<span class="banner-title">'+esc(bTitle)+'</span>'+
    '<span class="banner-meta">'+
    '<span>Services <strong>'+sum.up+' / '+sum.total+' up</strong></span>'+
    '<span>Uptime <strong>'+fmtUptimePct(sum.overall_uptime_pct)+'</strong></span>'+
    (sum.avg_latency_ms!==null&&sum.avg_latency_ms!==undefined?'<span>Avg <strong>'+sum.avg_latency_ms+' ms</strong></span>':"")+
    '</span></div>';

  const mons=statusData.monitors||[];
  const content=document.getElementById("content-slot");
  if(!mons.length){
    content.innerHTML='<div class="empty">No public API monitors have been published yet.</div>';
  }else{
    const groups=[];
    const byGroup={};
    mons.forEach(m=>{
      const g=m.group_name||"";
      if(!byGroup[g]){ byGroup[g]=[]; groups.push(g); }
      byGroup[g].push(m);
    });
    const showGroupHead=groups.length>1||(groups.length===1&&groups[0]!=="");
    content.innerHTML=groups.map(g=>{
      const cards=byGroup[g].map(m=>{
        const tone=m.status==="up"?"good":m.status==="down"?"bad":"warn";
        const badge=m.status==="up"?'<span class="badge good">OPERATIONAL</span>':
                    m.status==="down"?'<span class="badge bad">DOWN</span>':
                    m.status==="paused"?'<span class="badge neutral">PAUSED</span>':
                    '<span class="badge warn">PENDING</span>';
        const bars=m.bars||[];
        const barsHtml='<span class="uptime-ticks'+(bars.length>36?" dense":"")+'">'+
          bars.map((b,idx)=>'<i class="bar-'+esc(b.status)+'" data-bar-mon="'+esc(m.id)+'" data-bar-idx="'+idx+'"></i>').join("")+'</span>';
        const lat=m.last_check?(m.last_check.latency_ms+" ms"):"--";
        const checked=m.last_check?fmtWhen(m.last_check.checked_at*1000):"-";
        return '<div class="card"><div class="card-head">'+
          '<span class="sdot '+tone+'"></span><strong>'+esc(m.name)+'</strong>'+
          '<span class="spacer"></span>'+
          '<span class="chip">'+esc(lat)+'</span>'+badge+'</div>'+
          (m.url?'<div class="mon-url">'+esc(m.url)+'</div>':"")+
          '<div class="metric-row"><span class="uptime-big">'+fmtUptimePct(m.uptime_pct)+'</span>'+barsHtml+'</div>'+
          '<div class="uptime-axis"><span>'+esc(win.left)+'</span><span>'+esc(win.mid)+'</span><span>'+esc(win.right)+'</span></div>'+
          '<div class="chart-wrap"><canvas class="ts" id="pub-lat-'+esc(m.id)+'"></canvas></div>'+
          '<div class="stats-row">'+
          '<span>Checks <strong>'+m.up_checks+' / '+m.total_checks+' ok</strong></span>'+
          '<span>Avg <strong>'+(m.avg_latency_ms!==null&&m.avg_latency_ms!==undefined?m.avg_latency_ms+" ms":"--")+'</strong></span>'+
          (m.max_latency_ms!==null&&m.max_latency_ms!==undefined?'<span>Peak <strong>'+m.max_latency_ms+' ms</strong></span>':"")+
          '<span>Updated <strong>'+esc(checked)+'</strong></span>'+
          '</div></div>';
      }).join("");
      return (showGroupHead?'<div class="group-title">'+esc(g||"General")+'</div>':"")+
             '<div class="mon-list">'+cards+'</div>';
    }).join("");
    mons.forEach(m=>{
      const col=m.status==="down"?"#dc2626":m.status==="paused"?"#8a94a6":"#3b82f6";
      drawSparkline("pub-lat-"+m.id,m.latency_points||[],col);
    });
  }

  const incs=statusData.incidents||[];
  const incSlot=document.getElementById("incidents-slot");
  if(incs.length){
    incSlot.innerHTML='<div class="card inc-card"><div class="card-head"><strong>Recent Incidents</strong>'+
      '<span class="spacer"></span><span class="chip">'+incs.length+' in window</span></div>'+
      '<div style="margin-top:8px">'+incs.slice(0,15).map(i=>
        '<div class="trow"><span class="when">'+esc(fmtWhen(i.checked_at*1000))+'</span>'+
        '<span class="what"><strong>'+esc(i.monitor_name)+'</strong> '+
        '<span style="color:var(--muted)">'+esc(i.error||"Service unreachable")+'</span></span>'+
        '<span class="badge bad">'+(i.status_code?"HTTP "+i.status_code:"DOWN")+' · '+i.latency_ms+' ms</span></div>'
      ).join("")+'</div></div>';
  }else{
    incSlot.innerHTML="";
  }
}

async function loadStatus(){
  const w=computeWindow();
  const dot=document.getElementById("conn-dot"), txt=document.getElementById("conn-text");
  try{
    const r=await fetch("/api/public/status?start="+w.start+"&end="+w.end+"&bucket="+w.bucket);
    if(!r.ok) throw new Error("HTTP "+r.status);
    statusData=await r.json();
    const d=new Date(), pad=n=>String(n).padStart(2,"0");
    dot.className="dot";
    txt.textContent="Updated "+pad(d.getHours())+":"+pad(d.getMinutes())+":"+pad(d.getSeconds());
    renderAll();
  }catch(err){
    dot.className="dot bad";
    txt.textContent="Connection error";
    document.getElementById("content-slot").innerHTML='<div class="error-box">Could not load status data: '+esc(err.message)+'</div>';
  }
}

document.addEventListener("click",e=>{
  const mb=e.target.closest("[data-mode]");
  if(mb){ filter.mode=mb.dataset.mode; loadStatus(); return; }
  const ds=e.target.closest("[data-day-step]");
  if(ds){
    const today=todayIsoLocal();
    const base=filter.mode==="date"?filter.date:filter.mode==="yesterday"?shiftIsoDate(today,-1):today;
    const next=shiftIsoDate(base,Number(ds.dataset.dayStep)||0);
    if(next<=today){ filter.mode="date"; filter.date=next; loadStatus(); }
  }
});
document.addEventListener("mousemove",e=>{
  const tick=e.target.closest&&e.target.closest("[data-bar-mon]");
  if(!tick||!statusData) return;
  const mon=(statusData.monitors||[]).find(x=>x.id===tick.dataset.barMon);
  const idx=Number(tick.dataset.barIdx);
  if(!mon||!mon.bars||!mon.bars[idx]) return;
  const bar=mon.bars[idx], bsec=(statusData.window&&statusData.window.bucket_seconds)||3600;
  const st=bar.status==="up"?"Operational":bar.status==="degraded"?"Degraded":bar.status==="down"?"Down":"No data";
  let lines=["<strong>"+esc(fmtBarWindow(bar,bsec))+"</strong>","Status: <strong>"+st+"</strong>"];
  if(bar.total>0){
    lines.push("Uptime: <strong>"+fmtUptimePct(bar.uptime_pct)+"</strong> ("+bar.up+"/"+bar.total+" ok)");
    lines.push("Latency: avg <strong>"+bar.avg_ms+" ms</strong> · max "+bar.max_ms+" ms");
    if(bar.last_error) lines.push("Issue: "+esc(bar.last_error));
  }
  const tip=document.getElementById("tip");
  tip.innerHTML=lines.join("<br>");
  tip.style.display="block";
  tip.style.left=Math.min(window.innerWidth-230,e.clientX+14)+"px";
  tip.style.top=Math.max(10,e.clientY-72)+"px";
});
document.addEventListener("mouseout",e=>{
  if(e.target&&e.target.matches&&e.target.matches("[data-bar-mon]")){
    document.getElementById("tip").style.display="none";
  }
});
window.addEventListener("resize",()=>{
  if(statusData&&statusData.monitors){
    statusData.monitors.forEach(m=>{
      const col=m.status==="down"?"#dc2626":m.status==="paused"?"#8a94a6":"#3b82f6";
      drawSparkline("pub-lat-"+m.id,m.latency_points||[],col);
    });
  }
});
loadStatus();
setInterval(()=>{ if(!document.hidden) loadStatus(); },30000);
</script>
</body></html>
"""


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    '<rect width="64" height="64" rx="14" fill="#17233b"/>'
    '<text x="32" y="44" font-family="sans-serif" font-size="36" '
    'font-weight="700" fill="#ffffff" text-anchor="middle">O</text>'
    '<rect x="42" y="42" width="14" height="14" rx="4" fill="#5bc8d8"/>'
    "</svg>"
)


def _parse_monitor_window(query):
    """Parse optional start, end, and bucket query params for monitor status."""
    raw_start = (query.get("start") or [""])[0].strip()
    raw_end = (query.get("end") or [""])[0].strip()
    raw_bucket = (query.get("bucket") or [""])[0].strip()
    start = end = bucket = None
    try:
        if raw_start:
            start = int(raw_start)
        if raw_end:
            end = int(raw_end)
        if raw_bucket:
            bucket = int(raw_bucket)
            if bucket not in (3600, 21600, 86400):
                return None, None, None, "bucket must be 3600, 21600, or 86400"
    except ValueError:
        return None, None, None, "start, end, and bucket must be integers"
    if (start is None) != (end is None):
        return None, None, None, "start and end must be provided together"
    return start, end, bucket, None


class PanelHandler(BaseHTTPRequestHandler):
    server_version = f"OraclePanel/{VERSION}"
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.connection.settimeout(30)

    # -- helpers ---------------------------------------------------------
    def _send(self, status, body, content_type="application/json", headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if len(body) > 1024 and "gzip" in self.headers.get("Accept-Encoding", ""):
            body = gzip.compress(body, compresslevel=6)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(body)))
        if self.close_connection:
            self.send_header("Connection", "close")
        else:
            self.send_header("Connection", "keep-alive")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _redirect(self, location, headers=None):
        self._send(303, b"", "text/plain", {"Location": location, **(headers or {})})

    def _session(self):
        cookie_header = self.headers.get("Cookie", "")
        for part in cookie_header.split(";"):
            name, _, value = part.strip().partition("=")
            if name == SESSION_COOKIE:
                return value
        return ""

    def _authenticated(self):
        return valid_session(self._session())

    def _require_auth(self):
        if self._authenticated():
            return True
        self.close_connection = True
        self._send(401, {"error": "Not signed in"})
        return False

    def _require_csrf(self, form=None):
        token = self.headers.get("X-CSRF-Token", "")
        if not token and form:
            token = (form.get("csrf") or [""])[0]
        expected = csrf_token(self._session())
        if token and hmac.compare_digest(token, expected):
            return True
        self.close_connection = True
        self._send(403, {"error": "Invalid CSRF token"})
        return False

    def _read_body(self, max_bytes=512 * 1024):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return b""
        if length > max_bytes:
            return None
        return self.rfile.read(length)

    def _read_json(self):
        raw = self._read_body()
        if raw is None:
            self._send(413, {"error": "Request body too large"})
            return None
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._send(400, {"error": "Invalid JSON body"})
            return None
        if not isinstance(data, dict):
            self._send(400, {"error": "JSON body must be an object"})
            return None
        return data

    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        log(f"{self.client_address[0]} {format % args}")

    # -- routes ----------------------------------------------------------
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/favicon.ico":
            return self._send(
                200, FAVICON_SVG, "image/svg+xml",
                {"Cache-Control": "public, max-age=86400"},
            )
        if path == "/healthz":
            return self._send(200, {"status": "ok", "version": VERSION})
        if path in ("/status", "/status/"):
            settings = MONITORS.get_settings()
            if not settings["public_enabled"]:
                return self._send(404, PUBLIC_DISABLED_HTML, "text/html; charset=utf-8")
            return self._send(200, PUBLIC_STATUS_HTML, "text/html; charset=utf-8")
        if path == "/api/public/status":
            settings = MONITORS.get_settings()
            if not settings["public_enabled"]:
                return self._send(404, {"error": "Public status page is disabled"})
            start, end, bucket, err = _parse_monitor_window(parse_qs(parsed.query))
            if err:
                return self._send(400, {"error": err})
            return self._send(
                200,
                MONITORS.query_status(start=start, end=end, bucket_seconds=bucket, public_only=True),
                headers={"Cache-Control": "no-store"},
            )
        if path == "/":
            if self._authenticated():
                html = DASHBOARD_HTML.replace("__CSRF__", csrf_token(self._session()))
                return self._send(200, html, "text/html; charset=utf-8")
            html = LOGIN_HTML.replace("__ERROR__", "")
            return self._send(200, html, "text/html; charset=utf-8")
        if path == "/api/monitors":
            if not self._require_auth():
                return
            start, end, bucket, err = _parse_monitor_window(parse_qs(parsed.query))
            if err:
                return self._send(400, {"error": err})
            return self._send(
                200,
                MONITORS.query_status(start=start, end=end, bucket_seconds=bucket, public_only=False),
            )
        if path == "/api/host":
            if not self._require_auth():
                return
            return self._send(200, SAMPLER.current())
        if path == "/api/history":
            if not self._require_auth():
                return
            query = parse_qs(urlparse(self.path).query)
            range_name = (query.get("range") or ["15m"])[0]
            if range_name not in HISTORY_RANGES:
                return self._send(
                    400, {"error": "range must be one of 5m, 15m, 1h"}
                )
            return self._send(200, HISTORY.payload(HISTORY_RANGES[range_name]))
        if path == "/api/containers":
            if not self._require_auth():
                return
            return self._send(200, CONTAINERS_CACHE.get())
        if path == "/api/projects":
            if not self._require_auth():
                return
            return self._send(200, PROJECTS_CACHE.get())
        if path == "/api/deployments":
            if not self._require_auth():
                return
            return self._send(200, DEPLOYMENTS_CACHE.get())
        if path == "/api/storage":
            if not self._require_auth():
                return
            return self._send(200, STORAGE_CACHE.get())
        if path == "/api/settings":
            if not self._require_auth():
                return
            host = SAMPLER.current()["current"]
            return self._send(
                200,
                {
                    "version": VERSION,
                    "bind": BIND,
                    "port": PORT,
                    "projects_root": str(SRV_DIR),
                    "audit_log": str(AUDIT_LOG),
                    "monitors_db": str(MONITORS_DB),
                    "public_listener": f"{PUBLIC_BIND}:{PUBLIC_PORT}" if PUBLIC_PORT > 0 else "Main server (/status)",
                    "docker_socket": DOCKER_SOCK,
                    "session_ttl_hours": SESSION_TTL_SECONDS // 3600,
                    "hostname": host["hostname"],
                    "os": host["os"],
                    "arch": host["arch"],
                    "cpu_count": host["cpu_count"],
                    "mem_total": host["mem_total"],
                    "uptime_seconds": host["uptime_seconds"],
                },
            )
        match = re.match(r"^/api/containers/([^/]+)/logs$", path)
        if match:
            if not self._require_auth():
                return
            container_id = unquote(match.group(1))
            if not CONTAINER_ID_RE.match(container_id):
                return self._send(400, {"error": "Invalid container id"})
            query = parse_qs(urlparse(self.path).query)
            raw_tail = (query.get("tail") or ["200"])[0]
            try:
                tail = int(raw_tail)
            except ValueError:
                return self._send(400, {"error": "tail must be an integer"})
            if tail < 10 or tail > 1000:
                return self._send(400, {"error": "tail must be between 10 and 1000"})
            try:
                return self._send(
                    200,
                    container_logs(container_id, tail=tail),
                    "text/plain; charset=utf-8",
                )
            except DockerUnavailable as exc:
                return self._send(502, {"error": str(exc)})
        match = re.match(r"^/api/projects/([^/]+)/compose$", path)
        if match:
            if not self._require_auth():
                return
            project = find_project(unquote(match.group(1)))
            if project is None:
                return self._send(404, {"error": "Project not found"})
            compose_path = Path(project["path"]) / project["compose_file"]
            try:
                content = compose_path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                return self._send(500, {"error": f"Cannot read compose file: {exc}"})
            return self._send(
                200,
                {
                    "key": project["key"],
                    "name": project["name"],
                    "relative_path": project["relative_path"],
                    "compose_file": project["compose_file"],
                    "is_git": project["is_git"],
                    "has_env": project["has_env"],
                    "content": content,
                },
            )
        match = re.match(r"^/api/jobs/([A-Za-z0-9]+)$", path)
        if match:
            if not self._require_auth():
                return
            job = JOBS.get(match.group(1))
            if job is None:
                return self._send(404, {"error": "Job not found"})
            return self._send(200, job)
        if path == "/api/monitors":
            if not self._require_auth() or not self._require_csrf():
                return
            payload = self._read_json()
            if payload is None:
                return
            monitor, error, status = MONITORS.create_monitor(payload)
            if error:
                return self._send(status, {"error": error})
            return self._send(201, {"status": "ok", "monitor": monitor})
        if path == "/api/monitors/settings":
            if not self._require_auth() or not self._require_csrf():
                return
            payload = self._read_json()
            if payload is None:
                return
            settings, error = MONITORS.update_settings(payload)
            if error:
                return self._send(400, {"error": error})
            return self._send(200, {"status": "ok", "settings": settings})
        match = re.match(r"^/api/monitors/([a-f0-9]{12})/(update|delete|toggle|check)$", path)
        if match:
            if not self._require_auth() or not self._require_csrf():
                return
            monitor_id, action = match.group(1), match.group(2)
            if action == "update":
                payload = self._read_json()
                if payload is None:
                    return
                monitor, error, status = MONITORS.update_monitor(monitor_id, payload)
                if error:
                    return self._send(status, {"error": error})
                return self._send(200, {"status": "ok", "monitor": monitor})
            self._read_body()
            if action == "delete":
                ok, error, status = MONITORS.delete_monitor(monitor_id)
                if error:
                    return self._send(status, {"error": error})
                return self._send(200, {"status": "ok", "deleted": ok})
            if action == "toggle":
                monitor, error, status = MONITORS.toggle_monitor(monitor_id)
                if error:
                    return self._send(status, {"error": error})
                return self._send(200, {"status": "ok", "monitor": monitor})
            if action == "check":
                result, error, status = MONITORS.check_now(monitor_id)
                if error:
                    return self._send(status, {"error": error})
                return self._send(200, {"status": "ok", "result": result})
        return self._send(404, {"error": "Not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/login":
            return self._handle_login()
        if path == "/logout":
            form = parse_qs((self._read_body() or b"").decode("utf-8", "replace"))
            if self._authenticated() and not self._require_csrf(form):
                return
            return self._redirect(
                "/",
                {"Set-Cookie": f"{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"},
            )
        match = re.match(r"^/api/containers/([^/]+)/(start|stop|restart)$", path)
        if match:
            if not self._require_auth() or not self._require_csrf():
                return
            self._read_body()
            container_id = unquote(match.group(1))
            action = match.group(2)
            if not CONTAINER_ID_RE.match(container_id):
                return self._send(400, {"error": "Invalid container id"})
            try:
                ok, message = container_action(container_id, action)
            except DockerUnavailable as exc:
                audit(f"container.{action}", container_id, "docker-unavailable")
                return self._send(502, {"error": str(exc)})
            audit(f"container.{action}", container_id, "succeeded" if ok else "failed")
            refresh_caches_soon()
            if ok:
                return self._send(200, {"status": "ok", "message": message})
            return self._send(502, {"error": message})
        if path == "/api/projects/create":
            if not self._require_auth() or not self._require_csrf():
                return
            payload = self._read_json()
            if payload is None:
                return
            project, error, status = create_project(
                payload.get("path", ""),
                payload.get("compose_file", "compose.yaml"),
                payload.get("content", ""),
                payload.get("env_content", ""),
            )
            if error:
                return self._send(status, {"error": error})
            if payload.get("deploy"):
                job, job_err = JOBS.start(project, "redeploy")
                if job_err:
                    return self._send(409, {"error": job_err})
                return self._send(
                    202, {"status": "running", "project": project, "job_id": job["id"]}
                )
            return self._send(201, {"status": "ok", "project": project})
        if path == "/api/projects/clone":
            if not self._require_auth() or not self._require_csrf():
                return
            payload = self._read_json()
            if payload is None:
                return
            rel, target, path_err = validate_project_path(payload.get("path", ""))
            if path_err:
                return self._send(400, {"error": path_err})
            if target.exists():
                return self._send(409, {"error": f"Directory ~/srv/{rel} already exists."})
            repo_url, url_err = validate_git_url(payload.get("repo_url", ""))
            if url_err:
                return self._send(400, {"error": url_err})
            branch, branch_err = validate_git_branch(payload.get("branch", ""))
            if branch_err:
                return self._send(400, {"error": branch_err})
            job, job_err = JOBS.start_clone(
                rel,
                target,
                repo_url,
                branch=branch,
                env_content=payload.get("env_content", ""),
                deploy=bool(payload.get("deploy")),
            )
            if job_err:
                return self._send(409, {"error": job_err})
            return self._send(202, {"job_id": job["id"], "status": "running"})
        match = re.match(r"^/api/projects/([^/]+)/compose$", path)
        if match:
            if not self._require_auth() or not self._require_csrf():
                return
            payload = self._read_json()
            if payload is None:
                return
            project = find_project(unquote(match.group(1)))
            if project is None:
                return self._send(404, {"error": "Project not found"})
            updated, error, status = update_project_compose(
                project,
                payload.get("content", ""),
                payload.get("env_content", ""),
            )
            if error:
                return self._send(status, {"error": error})
            if payload.get("deploy"):
                job, job_err = JOBS.start(updated, "redeploy")
                if job_err:
                    return self._send(409, {"error": job_err})
                return self._send(
                    202, {"status": "running", "project": updated, "job_id": job["id"]}
                )
            return self._send(200, {"status": "ok", "project": updated})
        match = re.match(r"^/api/projects/([^/]+)/(redeploy|up|down|git-deploy)$", path)
        if match:
            if not self._require_auth() or not self._require_csrf():
                return
            self._read_body()
            project = find_project(unquote(match.group(1)))
            action = match.group(2)
            if project is None:
                return self._send(404, {"error": "Project not found"})
            if action == "git-deploy" and not project.get("is_git"):
                return self._send(400, {"error": "This project is not a Git repository."})
            job, error = JOBS.start(project, action)
            if error:
                return self._send(409, {"error": error})
            return self._send(202, {"job_id": job["id"], "status": "running"})
        if path == "/api/monitors":
            if not self._require_auth() or not self._require_csrf():
                return
            payload = self._read_json()
            if payload is None:
                return
            monitor, error, status = MONITORS.create_monitor(payload)
            if error:
                return self._send(status, {"error": error})
            return self._send(201, {"status": "ok", "monitor": monitor})
        if path == "/api/monitors/settings":
            if not self._require_auth() or not self._require_csrf():
                return
            payload = self._read_json()
            if payload is None:
                return
            settings, error = MONITORS.update_settings(payload)
            if error:
                return self._send(400, {"error": error})
            return self._send(200, {"status": "ok", "settings": settings})
        match = re.match(r"^/api/monitors/([a-f0-9]{12})/(update|delete|toggle|check)$", path)
        if match:
            if not self._require_auth() or not self._require_csrf():
                return
            monitor_id, action = match.group(1), match.group(2)
            if action == "update":
                payload = self._read_json()
                if payload is None:
                    return
                monitor, error, status = MONITORS.update_monitor(monitor_id, payload)
                if error:
                    return self._send(status, {"error": error})
                return self._send(200, {"status": "ok", "monitor": monitor})
            self._read_body()
            if action == "delete":
                ok, error, status = MONITORS.delete_monitor(monitor_id)
                if error:
                    return self._send(status, {"error": error})
                return self._send(200, {"status": "ok", "deleted": ok})
            if action == "toggle":
                monitor, error, status = MONITORS.toggle_monitor(monitor_id)
                if error:
                    return self._send(status, {"error": error})
                return self._send(200, {"status": "ok", "monitor": monitor})
            if action == "check":
                result, error, status = MONITORS.check_now(monitor_id)
                if error:
                    return self._send(status, {"error": error})
                return self._send(200, {"status": "ok", "result": result})
        return self._send(404, {"error": "Not found"})

    def _handle_login(self):
        ip = self.client_address[0]
        form = parse_qs((self._read_body() or b"").decode("utf-8", "replace"))
        password = (form.get("password") or [""])[0]
        if login_locked(ip):
            audit("login", ip, "locked-out")
            html = LOGIN_HTML.replace(
                "__ERROR__",
                '<div class="error">Too many failed attempts. Try again in a few minutes.</div>',
            )
            return self._send(429, html, "text/html; charset=utf-8")
        if PASSWORD_HASH and verify_password(password, PASSWORD_HASH):
            clear_login_failures(ip)
            audit("login", ip, "succeeded")
            cookie = (
                f"{SESSION_COOKIE}={make_session()}; Path=/; "
                f"Max-Age={SESSION_TTL_SECONDS}; HttpOnly; SameSite=Strict"
            )
            return self._redirect("/", {"Set-Cookie": cookie})
        record_login_failure(ip)
        audit("login", ip, "failed")
        html = LOGIN_HTML.replace(
            "__ERROR__", '<div class="error">Incorrect password.</div>'
        )
        return self._send(401, html, "text/html; charset=utf-8")


class PublicStatusHandler(BaseHTTPRequestHandler):
    """Read-only HTTP handler for an optional dedicated public status port.

    Serves only /, /status, /api/public/status, /favicon.ico, and /healthz;
    admin and Docker routes do not exist on this listener.
    """

    server_version = f"OraclePanelStatus/{VERSION}"
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.connection.settimeout(30)

    def _send(self, status, body, content_type="application/json", headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if len(body) > 1024 and "gzip" in self.headers.get("Accept-Encoding", ""):
            body = gzip.compress(body, compresslevel=6)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close" if self.close_connection else "keep-alive")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "no-referrer")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        log(f"[public] {self.client_address[0]} {format % args}")

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/favicon.ico":
            return self._send(
                200, FAVICON_SVG, "image/svg+xml",
                {"Cache-Control": "public, max-age=86400"},
            )
        if path == "/healthz":
            return self._send(200, {"status": "ok", "version": VERSION})
        if path in ("/", "/status", "/status/"):
            settings = MONITORS.get_settings()
            if not settings["public_enabled"]:
                return self._send(404, PUBLIC_DISABLED_HTML, "text/html; charset=utf-8")
            return self._send(200, PUBLIC_STATUS_HTML, "text/html; charset=utf-8")
        if path == "/api/public/status":
            settings = MONITORS.get_settings()
            if not settings["public_enabled"]:
                return self._send(404, {"error": "Public status page is disabled"})
            start, end, bucket, err = _parse_monitor_window(parse_qs(parsed.query))
            if err:
                return self._send(400, {"error": err})
            return self._send(
                200,
                MONITORS.query_status(start=start, end=end, bucket_seconds=bucket, public_only=True),
                headers={"Cache-Control": "no-store"},
            )
        return self._send(404, {"error": "Not found"})


def main(argv):
    if argv and argv[0] in ("-h", "--help"):
        print(
            "Usage:\n"
            "  panel.py                  Run the panel server.\n"
            "  panel.py hash-password    Read a password from stdin, print its hash.\n"
            "  panel.py --help           Show this help."
        )
        return 0
    if argv and argv[0] == "hash-password":
        password = sys.stdin.read().rstrip("\n")
        if not password:
            print("ERROR: empty password on stdin", file=sys.stderr)
            return 1
        print(hash_password(password))
        return 0
    if argv:
        print(f"ERROR: unknown argument: {argv[0]} (try --help)", file=sys.stderr)
        return 2
    if not PASSWORD_HASH or not SESSION_SECRET:
        print(
            "ERROR: PANEL_PASSWORD_HASH and PANEL_SESSION_SECRET must be set "
            "(see /etc/oracle-panel.env).",
            file=sys.stderr,
        )
        return 1

    threading.Thread(target=SAMPLER.run_forever, daemon=True).start()
    threading.Thread(target=MONITORS.run_forever, daemon=True).start()
    for cache in ALL_CACHES:
        threading.Thread(target=cache.run_forever, daemon=True).start()
    class _Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    if PUBLIC_PORT > 0:
        public_server = _Server((PUBLIC_BIND, PUBLIC_PORT), PublicStatusHandler)
        threading.Thread(target=public_server.serve_forever, daemon=True).start()
        log(f"Public status page listening on http://{PUBLIC_BIND}:{PUBLIC_PORT}/status")

    server = _Server((BIND, PORT), PanelHandler)
    log(f"Oracle Panel {VERSION} listening on http://{BIND}:{PORT}")
    log(f"Projects root: {SRV_DIR}; Docker socket: {DOCKER_SOCK}; Monitors DB: {MONITORS_DB}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log("Shutting down.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
