#!/usr/bin/env python3
"""macOS local traffic monitor based on a continuous nettop stream.

The collector intentionally uses only Python's standard library and macOS
system tools.  nettop is the per-process source; netstat is used only for
interface-wide cross-check counters.
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import os
import plistlib
import re
import signal
import shlex
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timedelta
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


APP_LABEL = "com.local.mac-traffic-monitor"
DEFAULT_INTERVAL = 5
DEFAULT_PORT = 8765
GB = 1000 ** 3
SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_DB = SCRIPT_DIR / "data" / "traffic.sqlite3"
DEFAULT_LOG_DIR = SCRIPT_DIR / "logs"

CONNECTION_PREFIX_RE = re.compile(r"^(tcp|udp|quic)\d*\s+", re.IGNORECASE)
PROCESS_RE = re.compile(r"^(?P<name>.+)\.(?P<pid>\d+)$")
APP_BUNDLE_RE = re.compile(r"/([^/]+)\.app/(?:Contents/)?", re.IGNORECASE)
SCRIPT_SUFFIXES = (
    ".py",
    ".pyw",
    ".sh",
    ".bash",
    ".zsh",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".rb",
    ".php",
    ".pl",
    ".lua",
    ".r",
)

PHYSICAL_INTERFACE_TYPES = {"wifi", "wired", "ethernet", "cellular", "external"}
NON_EXTERNAL_INTERFACE_TYPES = {"loopback", "awdl", "llw", "bridge"}


def now_epoch() -> int:
    return int(time.time())


def iso_local(ts: Optional[int] = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time())
    return dt.isoformat(timespec="seconds")


def today_start_epoch() -> int:
    now = datetime.now()
    return int(datetime(now.year, now.month, now.day).timestamp())


def human_bytes(value: Optional[float]) -> str:
    if value is None:
        return "-"
    value = float(value)
    sign = "-" if value < 0 else ""
    value = abs(value)
    units = ["B", "KB", "MB", "GB", "TB", "PB"]
    unit = units[0]
    for unit in units:
        if value < 1000 or unit == units[-1]:
            break
        value /= 1000.0
    if unit == "B":
        return f"{sign}{int(value)} {unit}"
    return f"{sign}{value:.2f} {unit}"


def parse_int(value: Any, default: int = 0) -> int:
    if value is None:
        return default
    text = str(value).strip()
    if not text or text == "-":
        return default
    try:
        return int(text)
    except ValueError:
        return default


def run_text(cmd: List[str], timeout: float = 4.0) -> str:
    try:
        proc = subprocess.run(
            cmd,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return proc.stdout or ""


def get_boot_id() -> str:
    text = run_text(["sysctl", "-n", "kern.boottime"], timeout=2.0).strip()
    match = re.search(r"sec\s*=\s*(\d+)", text)
    if match:
        return match.group(1)
    return "unknown"


def normalize_app_name(raw_name: str, command: str = "") -> str:
    command_match = APP_BUNDLE_RE.search(command or "")
    if command_match:
        return command_match.group(1)

    name = raw_name.strip() or "Unknown"
    lowered = name.lower()

    prefix_rules = [
        ("google chrome h", "Google Chrome"),
        ("google chrome", "Google Chrome"),
        ("safari web", "Safari"),
        ("com.apple.webkit", "Safari"),
        ("wechatappex", "WeChat"),
        ("wechat", "WeChat"),
        ("weixin", "WeChat"),
        ("tradingview hel", "TradingView"),
        ("tradingview", "TradingView"),
        ("codex (service)", "Codex"),
        ("codex", "Codex"),
        ("chatgpt", "ChatGPT"),
    ]
    for prefix, app in prefix_rules:
        if lowered.startswith(prefix):
            return app

    helper_patterns = [
        r"\s+Helper(?:\s+\(.*?\))?$",
        r"\s+Renderer$",
        r"\s+GPU$",
        r"\s+Plugin$",
        r"\s+Networking$",
        r"\s+Hel$",
        r"\s+H$",
    ]
    app = name
    for pattern in helper_patterns:
        app = re.sub(pattern, "", app, flags=re.IGNORECASE).strip()
    return app or name


def split_command(command: str) -> List[str]:
    if not command:
        return []
    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


def is_python_executable(token: str) -> bool:
    name = os.path.basename(token).lower()
    return name in {"python", "python3"} or name.startswith("python3.") or name == "python.exe"


def is_script_like_path(token: str) -> bool:
    return token.endswith(SCRIPT_SUFFIXES)


def compact_command(command: str, max_len: int = 180) -> str:
    command = " ".join(command.split())
    if len(command) <= max_len:
        return command
    return command[: max_len - 1] + "…"


def script_detail(raw_name: str, command: str) -> Tuple[str, str]:
    """Return a reader-facing process detail and a likely script path."""
    tokens = split_command(command)
    if not tokens:
        return raw_name, ""

    exe = os.path.basename(tokens[0])
    exe_lower = exe.lower()

    if is_python_executable(tokens[0]) or raw_name.lower().startswith("python"):
        py_pos = command.find(".py")
        if py_pos >= 0:
            script_end = py_pos + 3
            before_script_end = command[:script_end]
            absolute_start = before_script_end.rfind(" /")
            if absolute_start >= 0:
                path = before_script_end[absolute_start + 1 : script_end]
            elif " " in before_script_end:
                path = before_script_end.split(" ", 1)[1]
            else:
                path = before_script_end
            label = os.path.basename(path) or path
            return f"Python: {label}", path

        idx = 1
        while idx < len(tokens):
            token = tokens[idx]
            if token == "-m" and idx + 1 < len(tokens):
                module = tokens[idx + 1]
                return f"Python -m {module}", module
            if token in {"-c", "-"}:
                return f"Python {token}", token
            if token.startswith("-"):
                # Skip option arguments for common Python flags that take one.
                if token in {"-W", "-X"} and idx + 1 < len(tokens):
                    idx += 2
                else:
                    idx += 1
                continue
            path = token
            label = os.path.basename(path) or path
            return f"Python: {label}", path
        return "Python interpreter", ""

    script_runtimes = {
        "node": "Node",
        "ruby": "Ruby",
        "perl": "Perl",
        "php": "PHP",
        "bash": "bash",
        "zsh": "zsh",
        "sh": "sh",
    }
    runtime = script_runtimes.get(exe_lower)
    if runtime:
        for token in tokens[1:]:
            if token.startswith("-"):
                continue
            if is_script_like_path(token):
                return f"{runtime}: {os.path.basename(token) or token}", token
        return runtime, ""

    for token in tokens[1:]:
        if is_script_like_path(token):
            return f"{raw_name}: {os.path.basename(token) or token}", token

    return normalize_app_name(raw_name, command), ""


def split_process_entity(entity: str) -> Tuple[str, Optional[int]]:
    match = PROCESS_RE.match(entity.strip())
    if not match:
        return entity.strip() or "Unknown", None
    return match.group("name").strip() or "Unknown", int(match.group("pid"))


def is_connection_entity(entity: str) -> bool:
    return bool(CONNECTION_PREFIX_RE.match(entity.strip()))


def split_endpoint(endpoint: str) -> Tuple[str, Optional[str]]:
    endpoint = endpoint.strip()
    if endpoint in {"", "*"}:
        return endpoint or "*", None
    if endpoint in {"*:*", "*.*"}:
        return "*", "*"
    if endpoint.startswith("*:"):
        return "*", endpoint.split(":", 1)[1] or "*"

    if endpoint.count(":") == 1:
        host, port = endpoint.rsplit(":", 1)
        return host or "*", port or None

    if "." in endpoint:
        host, port = endpoint.rsplit(".", 1)
        if port.isdigit() or port == "*":
            return host or "*", port

    return endpoint, None


def parse_connection_entity(entity: str) -> Dict[str, Optional[str]]:
    entity = entity.strip()
    if " " in entity:
        protocol, rest = entity.split(None, 1)
    else:
        protocol, rest = entity, ""
    local_endpoint = rest
    remote_endpoint = ""
    if "<->" in rest:
        local_endpoint, remote_endpoint = rest.split("<->", 1)
    local_ip, local_port = split_endpoint(local_endpoint)
    remote_ip, remote_port = split_endpoint(remote_endpoint)
    return {
        "protocol": protocol,
        "local_ip": local_ip,
        "local_port": local_port,
        "remote_ip": remote_ip,
        "remote_port": remote_port,
        "endpoint": rest,
    }


def normalize_nettop_header(header: List[str]) -> List[str]:
    fields: List[str] = []
    used: Dict[str, int] = {}
    for idx, field in enumerate(header):
        name = field.strip()
        if idx == 1 and not name:
            name = "entity"
        elif not name:
            name = f"col_{idx}"
        if name in used:
            used[name] += 1
            name = f"{name}_{used[name]}"
        else:
            used[name] = 0
        fields.append(name)
    return fields


def row_from_csv_line(line: str, header: List[str]) -> Optional[Dict[str, str]]:
    try:
        row = next(csv.reader([line]))
    except csv.Error:
        return None
    if len(row) < len(header):
        row.extend([""] * (len(header) - len(row)))
    elif len(row) > len(header):
        row = row[: len(header)]
    return dict(zip(header, row))


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        PRAGMA foreign_keys=ON;

        CREATE TABLE IF NOT EXISTS metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_ts INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS counter_state (
            key TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            boot_id TEXT NOT NULL,
            identity TEXT NOT NULL,
            bytes_in_total INTEGER NOT NULL,
            bytes_out_total INTEGER NOT NULL,
            updated_ts INTEGER NOT NULL,
            meta_json TEXT NOT NULL DEFAULT '{}'
        );

        CREATE TABLE IF NOT EXISTS processes (
            identity TEXT PRIMARY KEY,
            pid INTEGER,
            process_start INTEGER,
            raw_process TEXT NOT NULL,
            app_name TEXT NOT NULL,
            detail_name TEXT,
            script_path TEXT,
            cwd TEXT,
            command TEXT,
            first_seen_ts INTEGER NOT NULL,
            last_seen_ts INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS process_samples (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sample_ts INTEGER NOT NULL,
            local_time TEXT NOT NULL,
            pid INTEGER,
            process_start INTEGER,
            process_identity TEXT NOT NULL,
            raw_process TEXT NOT NULL,
            app_name TEXT NOT NULL,
            detail_name TEXT,
            script_path TEXT,
            cwd TEXT,
            command TEXT,
            bytes_in_delta INTEGER NOT NULL,
            bytes_out_delta INTEGER NOT NULL,
            bytes_in_total INTEGER NOT NULL,
            bytes_out_total INTEGER NOT NULL,
            interval_seconds REAL NOT NULL,
            reset_detected INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS connection_samples (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sample_ts INTEGER NOT NULL,
            local_time TEXT NOT NULL,
            pid INTEGER,
            process_start INTEGER,
            process_identity TEXT NOT NULL,
            raw_process TEXT NOT NULL,
            app_name TEXT NOT NULL,
            protocol TEXT,
            local_ip TEXT,
            local_port TEXT,
            remote_ip TEXT,
            remote_port TEXT,
            endpoint TEXT,
            interface TEXT,
            interface_type TEXT,
            state TEXT,
            bytes_in_delta INTEGER NOT NULL,
            bytes_out_delta INTEGER NOT NULL,
            bytes_in_total INTEGER NOT NULL,
            bytes_out_total INTEGER NOT NULL,
            interval_seconds REAL NOT NULL,
            reset_detected INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS connections_latest (
            connection_key TEXT PRIMARY KEY,
            sample_ts INTEGER NOT NULL,
            pid INTEGER,
            process_start INTEGER,
            process_identity TEXT NOT NULL,
            raw_process TEXT NOT NULL,
            app_name TEXT NOT NULL,
            protocol TEXT,
            local_ip TEXT,
            local_port TEXT,
            remote_ip TEXT,
            remote_port TEXT,
            endpoint TEXT,
            interface TEXT,
            interface_type TEXT,
            state TEXT,
            bytes_in_total INTEGER NOT NULL,
            bytes_out_total INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS interface_samples (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sample_ts INTEGER NOT NULL,
            local_time TEXT NOT NULL,
            interface TEXT NOT NULL,
            interface_type TEXT NOT NULL,
            hardware_port TEXT,
            bytes_in_delta INTEGER NOT NULL,
            bytes_out_delta INTEGER NOT NULL,
            bytes_in_total INTEGER NOT NULL,
            bytes_out_total INTEGER NOT NULL,
            packets_in_total INTEGER NOT NULL,
            packets_out_total INTEGER NOT NULL,
            interval_seconds REAL NOT NULL,
            reset_detected INTEGER NOT NULL DEFAULT 0,
            active INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS interval_audits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sample_ts INTEGER NOT NULL,
            local_time TEXT NOT NULL,
            process_in_delta INTEGER NOT NULL,
            process_out_delta INTEGER NOT NULL,
            connection_in_delta INTEGER NOT NULL,
            connection_out_delta INTEGER NOT NULL,
            physical_interface_in_delta INTEGER NOT NULL,
            physical_interface_out_delta INTEGER NOT NULL,
            all_interface_in_delta INTEGER NOT NULL,
            all_interface_out_delta INTEGER NOT NULL,
            unattributed_in_delta INTEGER NOT NULL,
            unattributed_out_delta INTEGER NOT NULL,
            process_to_physical_ratio REAL
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sample_ts INTEGER NOT NULL,
            local_time TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            dedupe_key TEXT NOT NULL UNIQUE,
            severity TEXT NOT NULL,
            raw_process TEXT,
            app_name TEXT,
            pid INTEGER,
            remote_ip TEXT,
            remote_port TEXT,
            interface TEXT,
            rate_in_bps REAL NOT NULL,
            rate_out_bps REAL NOT NULL,
            bytes_in_window INTEGER NOT NULL,
            bytes_out_window INTEGER NOT NULL,
            bytes_total_window INTEGER NOT NULL,
            message TEXT NOT NULL,
            context_json TEXT NOT NULL DEFAULT '{}'
        );

        CREATE INDEX IF NOT EXISTS idx_process_samples_ts
            ON process_samples(sample_ts);
        CREATE INDEX IF NOT EXISTS idx_process_samples_app_ts
            ON process_samples(app_name, sample_ts);
        CREATE INDEX IF NOT EXISTS idx_process_samples_ts_app_summary
            ON process_samples(sample_ts, app_name, bytes_in_delta, bytes_out_delta);
        CREATE INDEX IF NOT EXISTS idx_process_samples_ts_identity_summary
            ON process_samples(sample_ts, process_identity, bytes_in_delta, bytes_out_delta);
        CREATE INDEX IF NOT EXISTS idx_connection_samples_ts
            ON connection_samples(sample_ts);
        CREATE INDEX IF NOT EXISTS idx_connection_samples_app_ts
            ON connection_samples(app_name, sample_ts);
        CREATE INDEX IF NOT EXISTS idx_interface_samples_ts
            ON interface_samples(sample_ts);
        CREATE INDEX IF NOT EXISTS idx_alerts_ts
            ON alerts(sample_ts);
        CREATE INDEX IF NOT EXISTS idx_interval_audits_ts
            ON interval_audits(sample_ts);
        """
    )
    ensure_column(conn, "processes", "detail_name", "TEXT")
    ensure_column(conn, "processes", "script_path", "TEXT")
    ensure_column(conn, "processes", "cwd", "TEXT")
    ensure_column(conn, "process_samples", "detail_name", "TEXT")
    ensure_column(conn, "process_samples", "script_path", "TEXT")
    ensure_column(conn, "process_samples", "cwd", "TEXT")
    ensure_column(conn, "process_samples", "command", "TEXT")


def ensure_column(conn: sqlite3.Connection, table: str, column: str, column_type: str) -> None:
    columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
    if column not in columns:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {column_type}")


def connect_db(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30)
    conn.row_factory = sqlite3.Row
    init_db(conn)
    return conn


def connect_summary_db(path: Path) -> sqlite3.Connection:
    if not path.exists():
        return connect_db(path)
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    return conn


@dataclass
class ProcessInfo:
    pid: Optional[int]
    start_epoch: Optional[int]
    command: str
    app_name: str
    detail_name: str
    script_path: str
    cwd: str
    identity: str


class ProcessResolver:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self.cache: Dict[Tuple[Optional[int], str], Tuple[int, ProcessInfo]] = {}

    def resolve(self, pid: Optional[int], raw_name: str, sample_ts: int) -> ProcessInfo:
        cache_key = (pid, raw_name)
        cached = self.cache.get(cache_key)
        if cached and sample_ts - cached[0] < 300:
            info = cached[1]
            self._upsert_process(info, raw_name, sample_ts)
            return info

        start_epoch: Optional[int] = None
        command = ""
        cwd = ""
        if pid is not None:
            start_epoch = self._process_start_epoch(pid)
            command = run_text(["ps", "-p", str(pid), "-o", "command="], timeout=2.0).strip()

        app_name = normalize_app_name(raw_name, command)
        detail_name, script_path = script_detail(raw_name, command)
        if pid is not None and script_path and is_script_like_path(script_path) and not os.path.isabs(script_path):
            cwd = self._process_cwd(pid)
            if cwd:
                script_path = os.path.normpath(os.path.join(cwd, script_path))
        start_part = str(start_epoch) if start_epoch is not None else "unknown"
        pid_part = str(pid) if pid is not None else "unknown"
        identity = f"{raw_name}:{pid_part}:{start_part}"
        info = ProcessInfo(pid, start_epoch, command, app_name, detail_name, script_path, cwd, identity)
        self.cache[cache_key] = (sample_ts, info)
        self._upsert_process(info, raw_name, sample_ts)
        return info

    def _process_start_epoch(self, pid: int) -> Optional[int]:
        text = run_text(["ps", "-p", str(pid), "-o", "lstart="], timeout=2.0).strip()
        if not text:
            return None
        try:
            return int(datetime.strptime(text, "%a %b %d %H:%M:%S %Y").timestamp())
        except ValueError:
            return None

    def _process_cwd(self, pid: int) -> str:
        text = run_text(["lsof", "-a", "-p", str(pid), "-d", "cwd", "-n", "-P"], timeout=2.0)
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 9 and parts[3] == "cwd":
                return " ".join(parts[8:])
        return ""

    def _upsert_process(self, info: ProcessInfo, raw_name: str, sample_ts: int) -> None:
        self.conn.execute(
            """
            INSERT INTO processes (
                identity, pid, process_start, raw_process, app_name,
                detail_name, script_path, cwd, command, first_seen_ts, last_seen_ts
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(identity) DO UPDATE SET
                raw_process=excluded.raw_process,
                app_name=excluded.app_name,
                detail_name=COALESCE(NULLIF(excluded.detail_name, ''), processes.detail_name),
                script_path=COALESCE(NULLIF(excluded.script_path, ''), processes.script_path),
                cwd=COALESCE(NULLIF(excluded.cwd, ''), processes.cwd),
                command=COALESCE(NULLIF(excluded.command, ''), processes.command),
                last_seen_ts=excluded.last_seen_ts
            """,
            (
                info.identity,
                info.pid,
                info.start_epoch,
                raw_name,
                info.app_name,
                info.detail_name,
                info.script_path,
                info.cwd,
                info.command,
                sample_ts,
                sample_ts,
            ),
        )


class InterfaceInventory:
    def __init__(self):
        self.hardware_ports: Dict[str, str] = {}
        self.refresh()

    def refresh(self) -> None:
        mapping: Dict[str, str] = {}
        text = run_text(["networksetup", "-listallhardwareports"], timeout=4.0)
        current_port = ""
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if line.startswith("Hardware Port:"):
                current_port = line.split(":", 1)[1].strip()
            elif line.startswith("Device:"):
                device = line.split(":", 1)[1].strip()
                if device and current_port:
                    mapping[device] = current_port
        if mapping:
            self.hardware_ports = mapping

    def hardware_port(self, interface: str) -> str:
        return self.hardware_ports.get(interface, "")

    def classify(self, interface: str) -> str:
        name = (interface or "").strip()
        if not name:
            return "undefined"
        lower = name.lower()
        port = self.hardware_port(name).lower()

        if lower.startswith("lo"):
            return "loopback"
        if lower.startswith("utun") or lower.startswith("tun") or lower.startswith("tap"):
            return "vpn"
        if lower.startswith("ppp") or lower.startswith("ipsec"):
            return "vpn"
        if lower.startswith("awdl"):
            return "awdl"
        if lower.startswith("llw"):
            return "llw"
        if lower.startswith("bridge"):
            return "bridge"
        if "wi-fi" in port or "wifi" in port or "airport" in port:
            return "wifi"
        if "ethernet" in port or "lan" in port or "thunderbolt" in port:
            return "wired"
        if lower.startswith("en"):
            return "ethernet"
        return "external"


def counter_delta(
    conn: sqlite3.Connection,
    *,
    key: str,
    kind: str,
    boot_id: str,
    identity: str,
    bytes_in_total: int,
    bytes_out_total: int,
    sample_ts: int,
    meta: Optional[Dict[str, Any]] = None,
) -> Tuple[int, int, float, int]:
    previous = conn.execute(
        "SELECT * FROM counter_state WHERE key = ?",
        (key,),
    ).fetchone()

    reset_detected = 0
    interval_seconds = 0.0
    delta_in = 0
    delta_out = 0

    if previous is not None:
        interval_seconds = max(0.0, float(sample_ts - int(previous["updated_ts"])))
        same_boot = previous["boot_id"] == boot_id
        same_identity = previous["identity"] == identity
        previous_in = int(previous["bytes_in_total"])
        previous_out = int(previous["bytes_out_total"])
        counters_ok = bytes_in_total >= previous_in and bytes_out_total >= previous_out
        if same_boot and same_identity and counters_ok:
            delta_in = bytes_in_total - previous_in
            delta_out = bytes_out_total - previous_out
        else:
            reset_detected = 1

    conn.execute(
        """
        INSERT INTO counter_state (
            key, kind, boot_id, identity, bytes_in_total, bytes_out_total,
            updated_ts, meta_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET
            kind=excluded.kind,
            boot_id=excluded.boot_id,
            identity=excluded.identity,
            bytes_in_total=excluded.bytes_in_total,
            bytes_out_total=excluded.bytes_out_total,
            updated_ts=excluded.updated_ts,
            meta_json=excluded.meta_json
        """,
        (
            key,
            kind,
            boot_id,
            identity,
            bytes_in_total,
            bytes_out_total,
            sample_ts,
            json.dumps(meta or {}, ensure_ascii=False),
        ),
    )
    return delta_in, delta_out, interval_seconds, reset_detected


def read_interface_counters(inventory: InterfaceInventory) -> List[Dict[str, Any]]:
    text = run_text(["netstat", "-ibn"], timeout=6.0)
    rows: List[Dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("Name "):
            continue
        parts = line.split()
        if len(parts) < 10 or len(parts) < 3 or not parts[2].startswith("<Link#"):
            continue
        try:
            ipkts = int(parts[-7])
            ibytes = int(parts[-5])
            opkts = int(parts[-4])
            obytes = int(parts[-2])
        except (ValueError, IndexError):
            continue
        name = parts[0]
        rows.append(
            {
                "interface": name,
                "interface_type": inventory.classify(name),
                "hardware_port": inventory.hardware_port(name),
                "bytes_in_total": ibytes,
                "bytes_out_total": obytes,
                "packets_in_total": ipkts,
                "packets_out_total": opkts,
                "active": 1 if (ibytes or obytes) else 0,
            }
        )
    return rows


class TrafficCollector:
    def __init__(self, db_path: Path, interval: int = DEFAULT_INTERVAL, verbose: bool = True):
        self.db_path = db_path
        self.interval = interval
        self.verbose = verbose
        self.stop_event = threading.Event()
        self.conn = connect_db(db_path)
        self.boot_id = get_boot_id()
        self.inventory = InterfaceInventory()
        self.resolver = ProcessResolver(self.conn)
        self.samples_processed = 0
        self.current_proc: Optional[subprocess.Popen[str]] = None

    def log(self, message: str) -> None:
        if self.verbose:
            print(f"{iso_local()} {message}", flush=True)

    def stop(self) -> None:
        self.stop_event.set()
        proc = self.current_proc
        if proc and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass

    def run(self, sample_limit: Optional[int] = None) -> None:
        self.log(f"collector starting db={self.db_path} interval={self.interval}s")
        backoff = 2
        while not self.stop_event.is_set():
            try:
                completed_limit = self._run_nettop_stream(sample_limit)
                if completed_limit:
                    break
            except KeyboardInterrupt:
                self.stop()
                break
            except Exception as exc:  # pragma: no cover - safety log for launchd.
                self.log(f"collector error: {exc!r}")

            if sample_limit is not None and self.samples_processed >= sample_limit:
                break
            if self.stop_event.is_set():
                break
            self.log(f"nettop stopped; restarting in {backoff}s")
            self.stop_event.wait(backoff)
            backoff = min(backoff * 2, 60)

        self.log("collector stopped")

    def _run_nettop_stream(self, sample_limit: Optional[int]) -> bool:
        cmd = [
            "nettop",
            "-L",
            "0",
            "-x",
            "-n",
            "-s",
            str(self.interval),
        ]
        self.log("starting: " + " ".join(cmd))
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self.current_proc = proc
        header: Optional[List[str]] = None
        sample_rows: List[Dict[str, str]] = []
        completed_limit = False

        assert proc.stdout is not None
        try:
            for raw_line in proc.stdout:
                if self.stop_event.is_set():
                    break
                line = raw_line.rstrip("\n")
                if not line:
                    continue
                if line.startswith("time,"):
                    if header is not None and sample_rows:
                        self.process_nettop_sample(sample_rows)
                        if sample_limit is not None and self.samples_processed >= sample_limit:
                            completed_limit = True
                            break
                    header = normalize_nettop_header(next(csv.reader([line])))
                    sample_rows = []
                    continue
                if header is None:
                    continue
                row = row_from_csv_line(line, header)
                if row is not None:
                    sample_rows.append(row)

            if not completed_limit and header is not None and sample_rows and not self.stop_event.is_set():
                self.process_nettop_sample(sample_rows)
                completed_limit = sample_limit is not None and self.samples_processed >= sample_limit
        finally:
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=4)
                except (OSError, subprocess.TimeoutExpired):
                    try:
                        proc.kill()
                    except OSError:
                        pass
            stderr = ""
            if proc.stderr is not None:
                try:
                    stderr = proc.stderr.read().strip()
                except OSError:
                    stderr = ""
            if stderr:
                self.log(f"nettop stderr: {stderr}")
            self.current_proc = None

        return completed_limit

    def process_nettop_sample(self, rows: List[Dict[str, str]]) -> None:
        sample_ts = now_epoch()
        local_time = iso_local(sample_ts)
        process_totals = {"in": 0, "out": 0}
        connection_totals = {"in": 0, "out": 0}
        current_info: Optional[ProcessInfo] = None
        current_raw = "Unknown"

        with self.conn:
            for row in rows:
                entity = (row.get("entity") or "").strip()
                if not entity:
                    continue
                if is_connection_entity(entity):
                    if current_info is None:
                        continue
                    connection_delta = self._record_connection(row, entity, current_info, current_raw, sample_ts, local_time)
                    connection_totals["in"] += connection_delta[0]
                    connection_totals["out"] += connection_delta[1]
                    continue

                raw_name, pid = split_process_entity(entity)
                if pid is None:
                    current_info = None
                    current_raw = raw_name
                    continue
                current_info = self.resolver.resolve(pid, raw_name, sample_ts)
                current_raw = raw_name
                process_delta = self._record_process(row, current_info, raw_name, sample_ts, local_time)
                process_totals["in"] += process_delta[0]
                process_totals["out"] += process_delta[1]

            interface_totals = self._record_interfaces(sample_ts, local_time)
            self._record_audit(sample_ts, local_time, process_totals, connection_totals, interface_totals)
            self._detect_alerts(sample_ts, local_time)
            self.conn.execute(
                """
                INSERT INTO metadata(key, value, updated_ts)
                VALUES('last_sample_ts', ?, ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_ts=excluded.updated_ts
                """,
                (str(sample_ts), sample_ts),
            )

        self.samples_processed += 1
        self.log(
            "sample "
            f"{self.samples_processed}: process={human_bytes(process_totals['in'] + process_totals['out'])} "
            f"physical={human_bytes(interface_totals['physical_in'] + interface_totals['physical_out'])}"
        )

    def _record_process(
        self,
        row: Dict[str, str],
        info: ProcessInfo,
        raw_name: str,
        sample_ts: int,
        local_time: str,
    ) -> Tuple[int, int]:
        bytes_in_total = parse_int(row.get("bytes_in"))
        bytes_out_total = parse_int(row.get("bytes_out"))
        delta_in, delta_out, interval_seconds, reset = counter_delta(
            self.conn,
            key=f"process:{info.identity}",
            kind="process",
            boot_id=self.boot_id,
            identity=info.identity,
            bytes_in_total=bytes_in_total,
            bytes_out_total=bytes_out_total,
            sample_ts=sample_ts,
            meta={"raw_process": raw_name, "app_name": info.app_name, "pid": info.pid},
        )
        self.conn.execute(
            """
            INSERT INTO process_samples (
                sample_ts, local_time, pid, process_start, process_identity,
                raw_process, app_name, detail_name, script_path, command,
                cwd, bytes_in_delta, bytes_out_delta,
                bytes_in_total, bytes_out_total, interval_seconds, reset_detected
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sample_ts,
                local_time,
                info.pid,
                info.start_epoch,
                info.identity,
                raw_name,
                info.app_name,
                info.detail_name,
                info.script_path,
                info.command,
                info.cwd,
                delta_in,
                delta_out,
                bytes_in_total,
                bytes_out_total,
                interval_seconds,
                reset,
            ),
        )
        return delta_in, delta_out

    def _record_connection(
        self,
        row: Dict[str, str],
        entity: str,
        info: ProcessInfo,
        raw_name: str,
        sample_ts: int,
        local_time: str,
    ) -> Tuple[int, int]:
        parsed = parse_connection_entity(entity)
        interface = (row.get("interface") or "").strip()
        interface_type = self.inventory.classify(interface)
        state = (row.get("state") or "").strip()
        bytes_in_total = parse_int(row.get("bytes_in"))
        bytes_out_total = parse_int(row.get("bytes_out"))
        connection_identity = (
            f"{info.identity}|{parsed['protocol']}|{parsed['endpoint']}|{interface}"
        )
        delta_in, delta_out, interval_seconds, reset = counter_delta(
            self.conn,
            key=f"connection:{connection_identity}",
            kind="connection",
            boot_id=self.boot_id,
            identity=connection_identity,
            bytes_in_total=bytes_in_total,
            bytes_out_total=bytes_out_total,
            sample_ts=sample_ts,
            meta={
                "raw_process": raw_name,
                "app_name": info.app_name,
                "interface": interface,
                "remote_ip": parsed["remote_ip"],
                "remote_port": parsed["remote_port"],
            },
        )
        self.conn.execute(
            """
            INSERT INTO connections_latest (
                connection_key, sample_ts, pid, process_start, process_identity,
                raw_process, app_name, protocol, local_ip, local_port, remote_ip,
                remote_port, endpoint, interface, interface_type, state,
                bytes_in_total, bytes_out_total
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(connection_key) DO UPDATE SET
                sample_ts=excluded.sample_ts,
                state=excluded.state,
                bytes_in_total=excluded.bytes_in_total,
                bytes_out_total=excluded.bytes_out_total,
                interface_type=excluded.interface_type
            """,
            (
                connection_identity,
                sample_ts,
                info.pid,
                info.start_epoch,
                info.identity,
                raw_name,
                info.app_name,
                parsed["protocol"],
                parsed["local_ip"],
                parsed["local_port"],
                parsed["remote_ip"],
                parsed["remote_port"],
                parsed["endpoint"],
                interface,
                interface_type,
                state,
                bytes_in_total,
                bytes_out_total,
            ),
        )
        if delta_in or delta_out or reset:
            self.conn.execute(
                """
                INSERT INTO connection_samples (
                    sample_ts, local_time, pid, process_start, process_identity,
                    raw_process, app_name, protocol, local_ip, local_port,
                    remote_ip, remote_port, endpoint, interface, interface_type,
                    state, bytes_in_delta, bytes_out_delta, bytes_in_total,
                    bytes_out_total, interval_seconds, reset_detected
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sample_ts,
                    local_time,
                    info.pid,
                    info.start_epoch,
                    info.identity,
                    raw_name,
                    info.app_name,
                    parsed["protocol"],
                    parsed["local_ip"],
                    parsed["local_port"],
                    parsed["remote_ip"],
                    parsed["remote_port"],
                    parsed["endpoint"],
                    interface,
                    interface_type,
                    state,
                    delta_in,
                    delta_out,
                    bytes_in_total,
                    bytes_out_total,
                    interval_seconds,
                    reset,
                ),
            )
        return delta_in, delta_out

    def _record_interfaces(self, sample_ts: int, local_time: str) -> Dict[str, int]:
        self.inventory.refresh()
        totals = {
            "physical_in": 0,
            "physical_out": 0,
            "all_in": 0,
            "all_out": 0,
        }
        for row in read_interface_counters(self.inventory):
            interface = row["interface"]
            interface_type = row["interface_type"]
            bytes_in_total = int(row["bytes_in_total"])
            bytes_out_total = int(row["bytes_out_total"])
            delta_in, delta_out, interval_seconds, reset = counter_delta(
                self.conn,
                key=f"interface:{interface}",
                kind="interface",
                boot_id=self.boot_id,
                identity=interface,
                bytes_in_total=bytes_in_total,
                bytes_out_total=bytes_out_total,
                sample_ts=sample_ts,
                meta={
                    "interface_type": interface_type,
                    "hardware_port": row["hardware_port"],
                },
            )
            self.conn.execute(
                """
                INSERT INTO interface_samples (
                    sample_ts, local_time, interface, interface_type, hardware_port,
                    bytes_in_delta, bytes_out_delta, bytes_in_total, bytes_out_total,
                    packets_in_total, packets_out_total, interval_seconds,
                    reset_detected, active
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sample_ts,
                    local_time,
                    interface,
                    interface_type,
                    row["hardware_port"],
                    delta_in,
                    delta_out,
                    bytes_in_total,
                    bytes_out_total,
                    int(row["packets_in_total"]),
                    int(row["packets_out_total"]),
                    interval_seconds,
                    reset,
                    int(row["active"]),
                ),
            )
            if interface_type not in NON_EXTERNAL_INTERFACE_TYPES:
                totals["all_in"] += delta_in
                totals["all_out"] += delta_out
            if interface_type in PHYSICAL_INTERFACE_TYPES:
                totals["physical_in"] += delta_in
                totals["physical_out"] += delta_out
        return totals

    def _record_audit(
        self,
        sample_ts: int,
        local_time: str,
        process_totals: Dict[str, int],
        connection_totals: Dict[str, int],
        interface_totals: Dict[str, int],
    ) -> None:
        process_total = process_totals["in"] + process_totals["out"]
        physical_total = interface_totals["physical_in"] + interface_totals["physical_out"]
        ratio = None
        if physical_total > 0:
            ratio = process_total / physical_total
        unattributed_in = max(interface_totals["physical_in"] - process_totals["in"], 0)
        unattributed_out = max(interface_totals["physical_out"] - process_totals["out"], 0)
        self.conn.execute(
            """
            INSERT INTO interval_audits (
                sample_ts, local_time, process_in_delta, process_out_delta,
                connection_in_delta, connection_out_delta,
                physical_interface_in_delta, physical_interface_out_delta,
                all_interface_in_delta, all_interface_out_delta,
                unattributed_in_delta, unattributed_out_delta,
                process_to_physical_ratio
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sample_ts,
                local_time,
                process_totals["in"],
                process_totals["out"],
                connection_totals["in"],
                connection_totals["out"],
                interface_totals["physical_in"],
                interface_totals["physical_out"],
                interface_totals["all_in"],
                interface_totals["all_out"],
                unattributed_in,
                unattributed_out,
                ratio,
            ),
        )

    def _detect_alerts(self, sample_ts: int, local_time: str) -> None:
        self._detect_app_window(sample_ts, local_time, "app_10m_1gb", 600, 1 * GB, "warning")
        self._detect_app_window(sample_ts, local_time, "app_1h_5gb", 3600, 5 * GB, "critical")
        self._detect_machine_window(sample_ts, local_time, "machine_1h_10gb", 3600, 10 * GB, "critical")
        self._detect_machine_day(sample_ts, local_time, "machine_day_50gb", 50 * GB, "critical")

    def _detect_app_window(
        self,
        sample_ts: int,
        local_time: str,
        rule_id: str,
        window_seconds: int,
        threshold: int,
        severity: str,
    ) -> None:
        start_ts = sample_ts - window_seconds
        rows = self.conn.execute(
            """
            SELECT app_name,
                   SUM(bytes_in_delta) AS bytes_in,
                   SUM(bytes_out_delta) AS bytes_out
            FROM process_samples
            WHERE sample_ts >= ?
            GROUP BY app_name
            HAVING (SUM(bytes_in_delta) + SUM(bytes_out_delta)) >= ?
            """,
            (start_ts, threshold),
        ).fetchall()
        for row in rows:
            app_name = row["app_name"]
            bytes_in = int(row["bytes_in"] or 0)
            bytes_out = int(row["bytes_out"] or 0)
            bucket = sample_ts // max(window_seconds, 1)
            dedupe = f"{rule_id}:{app_name}:{bucket}"
            detail = self._top_app_detail(app_name, start_ts)
            remote = self._top_remote_detail(app_name, start_ts)
            message = (
                f"{app_name} used {human_bytes(bytes_in + bytes_out)} "
                f"in {window_seconds // 60} minutes"
            )
            self._insert_alert(
                sample_ts,
                local_time,
                rule_id,
                dedupe,
                severity,
                detail.get("raw_process"),
                app_name,
                detail.get("pid"),
                remote.get("remote_ip"),
                remote.get("remote_port"),
                remote.get("interface"),
                bytes_in / window_seconds,
                bytes_out / window_seconds,
                bytes_in,
                bytes_out,
                message,
                {"window_seconds": window_seconds, "threshold_bytes": threshold},
            )

    def _detect_machine_window(
        self,
        sample_ts: int,
        local_time: str,
        rule_id: str,
        window_seconds: int,
        threshold: int,
        severity: str,
    ) -> None:
        start_ts = sample_ts - window_seconds
        row = self.conn.execute(
            """
            SELECT SUM(physical_interface_in_delta) AS bytes_in,
                   SUM(physical_interface_out_delta) AS bytes_out
            FROM interval_audits
            WHERE sample_ts >= ?
            """,
            (start_ts,),
        ).fetchone()
        bytes_in = scalar(row, "bytes_in")
        bytes_out = scalar(row, "bytes_out")
        if bytes_in + bytes_out < threshold:
            return
        top_app = self._top_app_detail(None, start_ts)
        top_remote = self._top_remote_detail(None, start_ts)
        bucket = sample_ts // max(window_seconds, 1)
        message = f"Machine used {human_bytes(bytes_in + bytes_out)} in 1 hour"
        self._insert_alert(
            sample_ts,
            local_time,
            rule_id,
            f"{rule_id}:{bucket}",
            severity,
            top_app.get("raw_process"),
            top_app.get("app_name"),
            top_app.get("pid"),
            top_remote.get("remote_ip"),
            top_remote.get("remote_port"),
            top_remote.get("interface"),
            bytes_in / window_seconds,
            bytes_out / window_seconds,
            bytes_in,
            bytes_out,
            message,
            {"window_seconds": window_seconds, "threshold_bytes": threshold},
        )

    def _detect_machine_day(self, sample_ts: int, local_time: str, rule_id: str, threshold: int, severity: str) -> None:
        start_ts = today_start_epoch()
        row = self.conn.execute(
            """
            SELECT SUM(physical_interface_in_delta) AS bytes_in,
                   SUM(physical_interface_out_delta) AS bytes_out
            FROM interval_audits
            WHERE sample_ts >= ?
            """,
            (start_ts,),
        ).fetchone()
        bytes_in = scalar(row, "bytes_in")
        bytes_out = scalar(row, "bytes_out")
        if bytes_in + bytes_out < threshold:
            return
        date_key = datetime.fromtimestamp(sample_ts).strftime("%Y-%m-%d")
        top_app = self._top_app_detail(None, start_ts)
        top_remote = self._top_remote_detail(None, start_ts)
        message = f"Machine used {human_bytes(bytes_in + bytes_out)} today"
        elapsed = max(1, sample_ts - start_ts)
        self._insert_alert(
            sample_ts,
            local_time,
            rule_id,
            f"{rule_id}:{date_key}",
            severity,
            top_app.get("raw_process"),
            top_app.get("app_name"),
            top_app.get("pid"),
            top_remote.get("remote_ip"),
            top_remote.get("remote_port"),
            top_remote.get("interface"),
            bytes_in / elapsed,
            bytes_out / elapsed,
            bytes_in,
            bytes_out,
            message,
            {"window_seconds": elapsed, "threshold_bytes": threshold},
        )

    def _top_app_detail(self, app_name: Optional[str], start_ts: int) -> Dict[str, Any]:
        params: List[Any] = [start_ts]
        app_clause = ""
        if app_name is not None:
            app_clause = "AND app_name = ?"
            params.append(app_name)
        row = self.conn.execute(
            f"""
            SELECT raw_process, app_name, pid,
                   SUM(bytes_in_delta + bytes_out_delta) AS total
            FROM process_samples
            WHERE sample_ts >= ? {app_clause}
            GROUP BY raw_process, app_name, pid
            ORDER BY total DESC
            LIMIT 1
            """,
            params,
        ).fetchone()
        return dict(row) if row else {}

    def _top_remote_detail(self, app_name: Optional[str], start_ts: int) -> Dict[str, Any]:
        params: List[Any] = [start_ts]
        app_clause = ""
        if app_name is not None:
            app_clause = "AND app_name = ?"
            params.append(app_name)
        row = self.conn.execute(
            f"""
            SELECT remote_ip, remote_port, interface,
                   SUM(bytes_in_delta + bytes_out_delta) AS total
            FROM connection_samples
            WHERE sample_ts >= ?
              AND COALESCE(remote_ip, '') NOT IN ('', '*')
              {app_clause}
            GROUP BY remote_ip, remote_port, interface
            ORDER BY total DESC
            LIMIT 1
            """,
            params,
        ).fetchone()
        return dict(row) if row else {}

    def _insert_alert(
        self,
        sample_ts: int,
        local_time: str,
        rule_id: str,
        dedupe_key: str,
        severity: str,
        raw_process: Optional[str],
        app_name: Optional[str],
        pid: Optional[int],
        remote_ip: Optional[str],
        remote_port: Optional[str],
        interface: Optional[str],
        rate_in_bps: float,
        rate_out_bps: float,
        bytes_in: int,
        bytes_out: int,
        message: str,
        context: Dict[str, Any],
    ) -> None:
        self.conn.execute(
            """
            INSERT OR IGNORE INTO alerts (
                sample_ts, local_time, rule_id, dedupe_key, severity,
                raw_process, app_name, pid, remote_ip, remote_port, interface,
                rate_in_bps, rate_out_bps, bytes_in_window, bytes_out_window,
                bytes_total_window, message, context_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sample_ts,
                local_time,
                rule_id,
                dedupe_key,
                severity,
                raw_process,
                app_name,
                pid,
                remote_ip,
                remote_port,
                interface,
                float(rate_in_bps),
                float(rate_out_bps),
                bytes_in,
                bytes_out,
                bytes_in + bytes_out,
                message,
                json.dumps(context, ensure_ascii=False),
            ),
        )


def scalar(row: Optional[sqlite3.Row], key: str, default: int = 0) -> int:
    if row is None:
        return default
    value = row[key]
    return int(value or default)


def fetch_app_totals(conn: sqlite3.Connection, start_ts: int, limit: int = 20) -> List[Dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT app_name,
               SUM(bytes_in_delta) AS bytes_in,
               SUM(bytes_out_delta) AS bytes_out,
               SUM(bytes_in_delta + bytes_out_delta) AS total
        FROM process_samples
        WHERE sample_ts >= ?
        GROUP BY app_name
        ORDER BY total DESC
        LIMIT ?
        """,
        (start_ts, limit),
    ).fetchall()
    return [dict(row) for row in rows]


def fetch_process_details(conn: sqlite3.Connection, start_ts: int, limit: int = 30) -> List[Dict[str, Any]]:
    rows = conn.execute(
        """
        WITH totals AS (
            SELECT
                process_identity,
                MAX(app_name) AS app_name,
                MAX(raw_process) AS raw_process,
                MAX(pid) AS pid,
                MAX(NULLIF(detail_name, '')) AS sample_detail_name,
                MAX(NULLIF(script_path, '')) AS sample_script_path,
                MAX(NULLIF(cwd, '')) AS sample_cwd,
                MAX(NULLIF(command, '')) AS sample_command,
                SUM(bytes_in_delta) AS bytes_in,
                SUM(bytes_out_delta) AS bytes_out,
                SUM(bytes_in_delta + bytes_out_delta) AS total
            FROM process_samples
            WHERE sample_ts >= ?
            GROUP BY process_identity
            ORDER BY total DESC
            LIMIT ?
        )
        SELECT
            t.process_identity,
            COALESCE(t.sample_detail_name, NULLIF(p.detail_name, '')) AS detail_name,
            COALESCE(t.sample_script_path, NULLIF(p.script_path, '')) AS script_path,
            COALESCE(t.sample_cwd, NULLIF(p.cwd, '')) AS cwd,
            COALESCE(t.sample_command, NULLIF(p.command, '')) AS command,
            t.app_name,
            t.raw_process,
            t.pid,
            t.bytes_in,
            t.bytes_out,
            t.total
        FROM totals t
        LEFT JOIN processes p ON p.identity = t.process_identity
        ORDER BY t.total DESC
        """,
        (start_ts, limit),
    ).fetchall()
    result: List[Dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        detail = item.get("detail_name") or ""
        script_path = item.get("script_path") or ""
        command = item.get("command") or ""
        if not detail:
            detail, script_path = script_detail(item.get("raw_process") or "Unknown", command)
        cwd = item.get("cwd") or ""
        if script_path and cwd and is_script_like_path(script_path) and not os.path.isabs(script_path):
            script_path = os.path.normpath(os.path.join(cwd, script_path))
        if script_path and not is_script_like_path(script_path) and not detail.startswith("Python -m "):
            script_path = ""
        item["detail_name"] = detail
        item["script_path"] = script_path
        item["command"] = compact_command(command)
        result.append(item)
    return result


def fetch_period_buckets(conn: sqlite3.Connection, start_ts: int, bucket: str) -> List[Dict[str, Any]]:
    if bucket == "hour":
        expr = "strftime('%Y-%m-%d %H:00', sample_ts, 'unixepoch', 'localtime')"
    elif bucket == "day":
        expr = "strftime('%Y-%m-%d', sample_ts, 'unixepoch', 'localtime')"
    else:
        raise ValueError(bucket)
    rows = conn.execute(
        f"""
        SELECT {expr} AS bucket,
               SUM(process_in_delta) AS bytes_in,
               SUM(process_out_delta) AS bytes_out,
               SUM(process_in_delta + process_out_delta) AS total
        FROM interval_audits
        WHERE sample_ts >= ?
        GROUP BY bucket
        ORDER BY bucket ASC
        """,
        (start_ts,),
    ).fetchall()
    return [dict(row) for row in rows]


def fetch_interface_totals(conn: sqlite3.Connection, start_ts: int) -> List[Dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT interface, interface_type, COALESCE(hardware_port, '') AS hardware_port,
               SUM(bytes_in_delta) AS bytes_in,
               SUM(bytes_out_delta) AS bytes_out,
               SUM(bytes_in_delta + bytes_out_delta) AS total,
               MAX(sample_ts) AS last_seen
        FROM interface_samples
        WHERE sample_ts >= ?
        GROUP BY interface, interface_type, hardware_port
        ORDER BY total DESC
        """,
        (start_ts,),
    ).fetchall()
    return [dict(row) for row in rows]


def fetch_recent_alerts(conn: sqlite3.Connection, limit: int = 50) -> List[Dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT sample_ts, local_time, rule_id, severity, raw_process, app_name,
               pid, remote_ip, remote_port, interface, rate_in_bps, rate_out_bps,
               bytes_in_window, bytes_out_window, bytes_total_window, message
        FROM alerts
        ORDER BY sample_ts DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [dict(row) for row in rows]


def build_summary(db_path: Path) -> Dict[str, Any]:
    conn = connect_summary_db(db_path)
    try:
        now = now_epoch()
        today_start = today_start_epoch()
        day_start = now - 24 * 3600
        week_start = now - 7 * 24 * 3600
        speed_start = now - 30

        last_sample_row = conn.execute("SELECT value FROM metadata WHERE key='last_sample_ts'").fetchone()
        last_sample_ts = int(last_sample_row["value"]) if last_sample_row else None

        process_today = conn.execute(
            """
            SELECT SUM(process_in_delta) AS bytes_in,
                   SUM(process_out_delta) AS bytes_out
            FROM interval_audits
            WHERE sample_ts >= ?
            """,
            (today_start,),
        ).fetchone()
        audit_today = conn.execute(
            """
            SELECT SUM(physical_interface_in_delta) AS physical_in,
                   SUM(physical_interface_out_delta) AS physical_out,
                   SUM(all_interface_in_delta) AS all_in,
                   SUM(all_interface_out_delta) AS all_out,
                   SUM(unattributed_in_delta) AS unattributed_in,
                   SUM(unattributed_out_delta) AS unattributed_out
            FROM interval_audits
            WHERE sample_ts >= ?
            """,
            (today_start,),
        ).fetchone()
        speed_row = conn.execute(
            """
            SELECT MIN(sample_ts) AS first_ts,
                   MAX(sample_ts) AS last_ts,
                   SUM(process_in_delta) AS process_in,
                   SUM(process_out_delta) AS process_out,
                   SUM(physical_interface_in_delta) AS physical_in,
                   SUM(physical_interface_out_delta) AS physical_out,
                   SUM(unattributed_in_delta) AS unattributed_in,
                   SUM(unattributed_out_delta) AS unattributed_out
            FROM interval_audits
            WHERE sample_ts >= ?
            """,
            (speed_start,),
        ).fetchone()
        elapsed = max(1, min(30, now - speed_start))
        if speed_row and speed_row["first_ts"] and speed_row["last_ts"] and speed_row["last_ts"] > speed_row["first_ts"]:
            elapsed = max(1, int(speed_row["last_ts"]) - int(speed_row["first_ts"]))

        top_today = fetch_app_totals(conn, today_start, 20)
        top_processes = fetch_process_details(conn, today_start, 30)
        hourly24 = fetch_period_buckets(conn, day_start, "hour")
        daily7 = fetch_period_buckets(conn, week_start, "day")
        interfaces_today = fetch_interface_totals(conn, today_start)
        alerts = fetch_recent_alerts(conn)

        latest_audits = conn.execute(
            """
            SELECT sample_ts, local_time, process_in_delta, process_out_delta,
                   physical_interface_in_delta, physical_interface_out_delta,
                   all_interface_in_delta, all_interface_out_delta,
                   unattributed_in_delta, unattributed_out_delta,
                   process_to_physical_ratio
            FROM interval_audits
            ORDER BY sample_ts DESC
            LIMIT 12
            """
        ).fetchall()

        return {
            "generated_at": iso_local(now),
            "db_path": str(db_path),
            "last_sample_ts": last_sample_ts,
            "last_sample_time": iso_local(last_sample_ts) if last_sample_ts else None,
            "current_speed": {
                "elapsed_seconds": elapsed,
                "process_in_bps": scalar(speed_row, "process_in") / elapsed,
                "process_out_bps": scalar(speed_row, "process_out") / elapsed,
                "physical_in_bps": scalar(speed_row, "physical_in") / elapsed,
                "physical_out_bps": scalar(speed_row, "physical_out") / elapsed,
                "unattributed_in_bps": scalar(speed_row, "unattributed_in") / elapsed,
                "unattributed_out_bps": scalar(speed_row, "unattributed_out") / elapsed,
            },
            "today": {
                "process_in": scalar(process_today, "bytes_in"),
                "process_out": scalar(process_today, "bytes_out"),
                "physical_in": scalar(audit_today, "physical_in"),
                "physical_out": scalar(audit_today, "physical_out"),
                "all_interface_in": scalar(audit_today, "all_in"),
                "all_interface_out": scalar(audit_today, "all_out"),
                "unattributed_in": scalar(audit_today, "unattributed_in"),
                "unattributed_out": scalar(audit_today, "unattributed_out"),
            },
            "top_today": top_today,
            "top_processes": top_processes,
            "hourly24": hourly24,
            "daily7": daily7,
            "interfaces_today": interfaces_today,
            "alerts": alerts,
            "latest_audits": [dict(row) for row in latest_audits],
        }
    finally:
        conn.close()


def dashboard_html() -> str:
    return """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>macOS Traffic Monitor</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #f6f7f9;
      --panel: #ffffff;
      --text: #17202a;
      --muted: #68717d;
      --line: #d9dee7;
      --accent: #0f766e;
      --warn: #b45309;
      --bad: #b91c1c;
      --good: #1d4ed8;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #101418;
        --panel: #171d23;
        --text: #e8edf2;
        --muted: #9aa6b2;
        --line: #303944;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font: 14px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      padding: 18px 22px;
      border-bottom: 1px solid var(--line);
      background: var(--panel);
      position: sticky;
      top: 0;
      z-index: 2;
    }
    h1 { font-size: 18px; margin: 0; letter-spacing: 0; }
    main { max-width: 1280px; margin: 0 auto; padding: 18px; }
    .muted { color: var(--muted); }
    .grid { display: grid; gap: 12px; }
    .metrics { grid-template-columns: repeat(4, minmax(160px, 1fr)); }
    .two { grid-template-columns: 1.1fr .9fr; }
    .panel {
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 14px;
      overflow: hidden;
    }
    .metric .label { color: var(--muted); font-size: 12px; }
    .metric .value { font-size: 22px; font-weight: 700; margin-top: 5px; }
    .metric .split { margin-top: 8px; display: flex; gap: 12px; color: var(--muted); flex-wrap: wrap; }
    h2 { margin: 0 0 10px; font-size: 15px; }
    table { width: 100%; border-collapse: collapse; table-layout: fixed; }
    th, td { padding: 8px 7px; border-bottom: 1px solid var(--line); text-align: right; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    th:first-child, td:first-child { text-align: left; }
    th { color: var(--muted); font-weight: 600; font-size: 12px; }
    #hourly th:first-child, #hourly td:first-child { width: 112px; }
    #daily th:first-child, #daily td:first-child { width: 98px; }
    .command { color: var(--muted); font-size: 12px; }
    .bar { height: 8px; background: #dbe4ee; border-radius: 999px; overflow: hidden; }
    .bar > span { display: block; height: 100%; background: var(--accent); }
    .alert { border-left: 4px solid var(--warn); padding: 9px 10px; margin-top: 8px; background: color-mix(in srgb, var(--warn) 9%, transparent); border-radius: 6px; }
    .alert.critical { border-left-color: var(--bad); background: color-mix(in srgb, var(--bad) 9%, transparent); }
    .row { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; }
    .status-dot { width: 9px; height: 9px; border-radius: 50%; background: var(--bad); display: inline-block; margin-right: 6px; }
    .status-dot.live { background: var(--accent); }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    @media (max-width: 900px) {
      .metrics, .two { grid-template-columns: 1fr; }
      header { align-items: flex-start; flex-direction: column; }
    }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>macOS Traffic Monitor</h1>
      <div class="muted"><span id="liveDot" class="status-dot"></span><span id="status">loading</span></div>
    </div>
    <div class="muted">127.0.0.1 only · refresh 5s</div>
  </header>
  <main class="grid">
    <section class="grid metrics">
      <div class="panel metric"><div class="label">当前实时速度 · 进程合计</div><div class="value" id="speedProcess">-</div><div class="split"><span id="speedProcessIn">↓ -</span><span id="speedProcessOut">↑ -</span></div></div>
      <div class="panel metric"><div class="label">当前实时速度 · 物理网卡</div><div class="value" id="speedPhysical">-</div><div class="split"><span id="speedPhysicalIn">↓ -</span><span id="speedPhysicalOut">↑ -</span></div></div>
      <div class="panel metric"><div class="label">今天总流量 · 应用</div><div class="value" id="todayProcess">-</div><div class="split"><span id="todayProcessIn">↓ -</span><span id="todayProcessOut">↑ -</span></div></div>
      <div class="panel metric"><div class="label">未能归属到应用</div><div class="value" id="todayUnattributed">-</div><div class="split"><span id="todayUnattributedIn">↓ -</span><span id="todayUnattributedOut">↑ -</span></div></div>
    </section>

    <section class="grid two">
      <div class="panel">
        <div class="row"><h2>今天流量最高的应用</h2><span class="muted" id="topAppHint"></span></div>
        <table id="topApps"><thead><tr><th>应用</th><th>下载</th><th>上传</th><th>合计</th><th>占比</th></tr></thead><tbody></tbody></table>
      </div>
      <div class="panel">
        <h2>网络接口</h2>
        <table id="interfaces"><thead><tr><th>接口</th><th>类型</th><th>下载</th><th>上传</th><th>合计</th></tr></thead><tbody></tbody></table>
      </div>
    </section>

    <section class="panel">
      <div class="row"><h2>脚本 / 命令级流量</h2><span class="muted">按 PID 和启动时间区分</span></div>
      <table id="topProcesses"><thead><tr><th>脚本 / 命令</th><th>应用</th><th>PID</th><th>下载</th><th>上传</th><th>合计</th></tr></thead><tbody></tbody></table>
    </section>

    <section class="grid two">
      <div class="panel">
        <h2>最近24小时</h2>
        <table id="hourly"><thead><tr><th>小时</th><th>下载</th><th>上传</th><th>合计</th><th></th></tr></thead><tbody></tbody></table>
      </div>
      <div class="panel">
        <h2>最近7天</h2>
        <table id="daily"><thead><tr><th>日期</th><th>下载</th><th>上传</th><th>合计</th><th></th></tr></thead><tbody></tbody></table>
      </div>
    </section>

    <section class="grid two">
      <div class="panel">
        <h2>异常</h2>
        <div id="alerts"></div>
      </div>
      <div class="panel">
        <h2>最近交叉校验</h2>
        <table id="audits"><thead><tr><th>时间</th><th>应用合计</th><th>物理网卡</th><th>未归属</th><th>比例</th></tr></thead><tbody></tbody></table>
      </div>
    </section>
  </main>
  <script>
    const fmtBytes = (v) => {
      v = Number(v || 0);
      const units = ["B", "KB", "MB", "GB", "TB", "PB"];
      let i = 0;
      while (Math.abs(v) >= 1000 && i < units.length - 1) { v /= 1000; i++; }
      return i === 0 ? `${Math.round(v)} ${units[i]}` : `${v.toFixed(2)} ${units[i]}`;
    };
    const fmtSpeed = (v) => `${fmtBytes(v)}/s`;
    const total = (r) => Number(r.bytes_in || r.process_in || r.physical_in || 0) + Number(r.bytes_out || r.process_out || r.physical_out || 0);
    const setText = (id, text) => { document.getElementById(id).textContent = text; };
    const tbody = (id) => document.querySelector(`#${id} tbody`);
    const bar = (value, max) => `<div class="bar"><span style="width:${max ? Math.max(2, Math.round(value / max * 100)) : 0}%"></span></div>`;
    const esc = (v) => String(v || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    const compactHour = (v) => String(v || "").replace(/^\\d{4}-/, "");

    function renderTable(id, rows, cells) {
      const body = tbody(id);
      body.innerHTML = rows.map((row) => `<tr>${cells(row).join("")}</tr>`).join("");
    }

    let summaryLoading = false;
    async function load() {
      if (summaryLoading) return;
      summaryLoading = true;
      try {
      const res = await fetch("/api/summary", { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      const lastAge = data.last_sample_ts ? Math.round(Date.now() / 1000 - data.last_sample_ts) : null;
      const live = lastAge !== null && lastAge < 20;
      document.getElementById("liveDot").classList.toggle("live", live);
      setText("status", live ? `live · last sample ${lastAge}s ago` : `stale · last sample ${data.last_sample_time || "-"}`);

      const sp = data.current_speed;
      setText("speedProcess", fmtSpeed(sp.process_in_bps + sp.process_out_bps));
      setText("speedProcessIn", `↓ ${fmtSpeed(sp.process_in_bps)}`);
      setText("speedProcessOut", `↑ ${fmtSpeed(sp.process_out_bps)}`);
      setText("speedPhysical", fmtSpeed(sp.physical_in_bps + sp.physical_out_bps));
      setText("speedPhysicalIn", `↓ ${fmtSpeed(sp.physical_in_bps)}`);
      setText("speedPhysicalOut", `↑ ${fmtSpeed(sp.physical_out_bps)}`);

      const t = data.today;
      setText("todayProcess", fmtBytes(t.process_in + t.process_out));
      setText("todayProcessIn", `↓ ${fmtBytes(t.process_in)}`);
      setText("todayProcessOut", `↑ ${fmtBytes(t.process_out)}`);
      setText("todayUnattributed", fmtBytes(t.unattributed_in + t.unattributed_out));
      setText("todayUnattributedIn", `↓ ${fmtBytes(t.unattributed_in)}`);
      setText("todayUnattributedOut", `↑ ${fmtBytes(t.unattributed_out)}`);

      const topMax = Math.max(...data.top_today.map((r) => Number(r.total || 0)), 1);
      setText("topAppHint", data.top_today[0] ? `${data.top_today[0].app_name} · ${fmtBytes(data.top_today[0].total)}` : "no data");
      renderTable("topApps", data.top_today, (r) => [
        `<td title="${r.app_name}">${r.app_name}</td>`,
        `<td>${fmtBytes(r.bytes_in)}</td>`,
        `<td>${fmtBytes(r.bytes_out)}</td>`,
        `<td>${fmtBytes(r.total)}</td>`,
        `<td>${bar(Number(r.total || 0), topMax)}</td>`
      ]);

      renderTable("interfaces", data.interfaces_today, (r) => [
        `<td title="${r.hardware_port || ""}">${r.interface}</td>`,
        `<td>${r.interface_type}</td>`,
        `<td>${fmtBytes(r.bytes_in)}</td>`,
        `<td>${fmtBytes(r.bytes_out)}</td>`,
        `<td>${fmtBytes(r.total)}</td>`
      ]);

      renderTable("topProcesses", data.top_processes || [], (r) => [
        `<td title="${esc(r.command || r.script_path || r.detail_name)}"><div>${esc(r.detail_name)}</div><div class="command">${esc(r.script_path || r.cwd || r.command || "")}</div></td>`,
        `<td>${esc(r.app_name)}</td>`,
        `<td>${r.pid || "-"}</td>`,
        `<td>${fmtBytes(r.bytes_in)}</td>`,
        `<td>${fmtBytes(r.bytes_out)}</td>`,
        `<td>${fmtBytes(r.total)}</td>`
      ]);

      const hourMax = Math.max(...data.hourly24.map((r) => Number(r.total || 0)), 1);
      renderTable("hourly", data.hourly24.slice(-24), (r) => [
        `<td title="${esc(r.bucket)}">${esc(compactHour(r.bucket))}</td>`,
        `<td>${fmtBytes(r.bytes_in)}</td>`,
        `<td>${fmtBytes(r.bytes_out)}</td>`,
        `<td>${fmtBytes(r.total)}</td>`,
        `<td>${bar(Number(r.total || 0), hourMax)}</td>`
      ]);

      const dayMax = Math.max(...data.daily7.map((r) => Number(r.total || 0)), 1);
      renderTable("daily", data.daily7, (r) => [
        `<td>${r.bucket}</td>`,
        `<td>${fmtBytes(r.bytes_in)}</td>`,
        `<td>${fmtBytes(r.bytes_out)}</td>`,
        `<td>${fmtBytes(r.total)}</td>`,
        `<td>${bar(Number(r.total || 0), dayMax)}</td>`
      ]);

      const alerts = document.getElementById("alerts");
      alerts.innerHTML = data.alerts.length ? data.alerts.slice(0, 12).map((a) => `
        <div class="alert ${a.severity}">
          <div><strong>${a.local_time}</strong> · ${a.message}</div>
          <div class="muted">${a.app_name || "machine"} ${a.raw_process ? "(" + a.raw_process + ")" : ""} · remote ${a.remote_ip || "-"}:${a.remote_port || "-"} · speed ↓ ${fmtSpeed(a.rate_in_bps)} ↑ ${fmtSpeed(a.rate_out_bps)}</div>
        </div>
      `).join("") : `<div class="muted">No alerts yet.</div>`;

      renderTable("audits", data.latest_audits, (r) => {
        const processTotal = Number(r.process_in_delta || 0) + Number(r.process_out_delta || 0);
        const physicalTotal = Number(r.physical_interface_in_delta || 0) + Number(r.physical_interface_out_delta || 0);
        const unattributed = Number(r.unattributed_in_delta || 0) + Number(r.unattributed_out_delta || 0);
        const ratio = r.process_to_physical_ratio === null ? "-" : `${Number(r.process_to_physical_ratio).toFixed(2)}x`;
        return [
          `<td>${r.local_time.split("T").pop()}</td>`,
          `<td>${fmtBytes(processTotal)}</td>`,
          `<td>${fmtBytes(physicalTotal)}</td>`,
          `<td>${fmtBytes(unattributed)}</td>`,
          `<td>${ratio}</td>`
        ];
      });
      } finally {
        summaryLoading = false;
      }
    }

    load().catch((err) => setText("status", `error: ${err}`));
    setInterval(() => load().catch((err) => setText("status", `error: ${err}`)), 5000);
  </script>
</body>
</html>
"""


class DashboardHandler(BaseHTTPRequestHandler):
    db_path: Path = DEFAULT_DB
    summary_cache: Dict[str, Any] = {"ts": 0.0, "data": None}
    summary_cache_lock = threading.Lock()
    summary_cache_ttl = 4.0

    def log_message(self, fmt: str, *args: Any) -> None:
        print(f"{iso_local()} web {self.address_string()} {fmt % args}", flush=True)

    def do_HEAD(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in {"/", "/api/summary", "/api/health"}:
            self.send_response(HTTPStatus.OK)
            content_type = "text/html; charset=utf-8" if parsed.path == "/" else "application/json; charset=utf-8"
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        self.send_error(HTTPStatus.NOT_FOUND, "not found")

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/":
            self._send_bytes(dashboard_html().encode("utf-8"), "text/html; charset=utf-8")
            return
        if parsed.path == "/api/summary":
            data = self._summary()
            self._send_json(data)
            return
        if parsed.path == "/api/health":
            self._send_json({"ok": True, "time": iso_local(), "db_path": str(self.db_path)})
            return
        self.send_error(HTTPStatus.NOT_FOUND, "not found")

    def _send_json(self, payload: Dict[str, Any]) -> None:
        self._send_bytes(json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _send_bytes(self, payload: bytes, content_type: str) -> None:
        try:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            return

    def _summary(self) -> Dict[str, Any]:
        now = time.time()
        cls = type(self)
        with cls.summary_cache_lock:
            cached = cls.summary_cache.get("data")
            if cached is not None and now - float(cls.summary_cache.get("ts", 0.0)) < cls.summary_cache_ttl:
                return cached
            data = build_summary(self.db_path)
            cls.summary_cache = {"ts": time.time(), "data": data}
            return data


def serve_dashboard(db_path: Path, host: str, port: int, stop_event: Optional[threading.Event] = None) -> None:
    if host not in {"127.0.0.1", "localhost"}:
        raise ValueError("dashboard host must be 127.0.0.1 or localhost")
    DashboardHandler.db_path = db_path
    server = ThreadingHTTPServer((host, port), DashboardHandler)
    server.daemon_threads = True
    print(f"{iso_local()} dashboard listening on http://{host}:{port}", flush=True)
    if stop_event is None:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        while not stop_event.is_set():
            stop_event.wait(0.5)
    finally:
        server.shutdown()
        server.server_close()


def print_summary(db_path: Path) -> None:
    data = build_summary(db_path)
    today = data["today"]
    print(f"Database: {db_path}")
    print(f"Last sample: {data['last_sample_time'] or '-'}")
    print(
        "Today app total: "
        f"down {human_bytes(today['process_in'])}, "
        f"up {human_bytes(today['process_out'])}, "
        f"total {human_bytes(today['process_in'] + today['process_out'])}"
    )
    print(
        "Today physical interfaces: "
        f"down {human_bytes(today['physical_in'])}, "
        f"up {human_bytes(today['physical_out'])}, "
        f"total {human_bytes(today['physical_in'] + today['physical_out'])}"
    )
    print(
        "Today unattributed: "
        f"down {human_bytes(today['unattributed_in'])}, "
        f"up {human_bytes(today['unattributed_out'])}, "
        f"total {human_bytes(today['unattributed_in'] + today['unattributed_out'])}"
    )
    print("\nTop apps today:")
    for row in data["top_today"][:10]:
        print(
            f"  {row['app_name']}: down {human_bytes(row['bytes_in'])}, "
            f"up {human_bytes(row['bytes_out'])}, total {human_bytes(row['total'])}"
        )
    print("\nTop scripts/processes today:")
    for row in data["top_processes"][:10]:
        location = f" ({row['script_path']})" if row.get("script_path") else ""
        command = f" -- {row['command']}" if row.get("command") else ""
        print(
            f"  {row['detail_name']}{location} [pid {row['pid']}]: "
            f"down {human_bytes(row['bytes_in'])}, "
            f"up {human_bytes(row['bytes_out'])}, total {human_bytes(row['total'])}"
            f"{command}"
        )
    print("\nRecent audit intervals:")
    for row in data["latest_audits"][:5]:
        process_total = row["process_in_delta"] + row["process_out_delta"]
        physical_total = row["physical_interface_in_delta"] + row["physical_interface_out_delta"]
        unattributed = row["unattributed_in_delta"] + row["unattributed_out_delta"]
        ratio = row["process_to_physical_ratio"]
        ratio_text = "-" if ratio is None else f"{ratio:.2f}x"
        print(
            f"  {row['local_time']}: process {human_bytes(process_total)}, "
            f"physical {human_bytes(physical_total)}, "
            f"unattributed {human_bytes(unattributed)}, ratio {ratio_text}"
        )


def write_launchd_plist(path: Path, db_path: Path, port: int, interval: int) -> None:
    plist = {
        "Label": APP_LABEL,
        "ProgramArguments": [
            "/usr/bin/python3",
            str(Path(__file__).resolve()),
            "--db",
            str(db_path),
            "run",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--interval",
            str(interval),
        ],
        "WorkingDirectory": str(SCRIPT_DIR),
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "StandardOutPath": str(DEFAULT_LOG_DIR / "traffic-monitor.out.log"),
        "StandardErrorPath": str(DEFAULT_LOG_DIR / "traffic-monitor.err.log"),
        "EnvironmentVariables": {
            "PYTHONUNBUFFERED": "1",
        },
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        plistlib.dump(plist, handle)


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="macOS nettop-based local traffic monitor")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB, help=f"SQLite database path (default: {DEFAULT_DB})")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="run collector and dashboard")
    run_p.add_argument("--interval", type=int, default=DEFAULT_INTERVAL)
    run_p.add_argument("--host", default="127.0.0.1")
    run_p.add_argument("--port", type=int, default=DEFAULT_PORT)
    run_p.add_argument("--samples", type=int, default=None, help=argparse.SUPPRESS)

    collect_p = sub.add_parser("collect", help="run collector only")
    collect_p.add_argument("--interval", type=int, default=DEFAULT_INTERVAL)
    collect_p.add_argument("--samples", type=int, default=None, help="stop after this many nettop samples")

    web_p = sub.add_parser("web", help="run dashboard only")
    web_p.add_argument("--host", default="127.0.0.1")
    web_p.add_argument("--port", type=int, default=DEFAULT_PORT)

    sub.add_parser("summary", help="print text summary")

    plist_p = sub.add_parser("write-plist", help="write launchd plist")
    plist_p.add_argument("--path", type=Path, required=True)
    plist_p.add_argument("--port", type=int, default=DEFAULT_PORT)
    plist_p.add_argument("--interval", type=int, default=DEFAULT_INTERVAL)

    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    db_path = args.db.resolve()
    DEFAULT_LOG_DIR.mkdir(parents=True, exist_ok=True)

    if args.command == "collect":
        collector = TrafficCollector(db_path, interval=args.interval)
        install_signal_handlers(collector.stop)
        collector.run(sample_limit=args.samples)
        return 0

    if args.command == "run":
        collector = TrafficCollector(db_path, interval=args.interval)
        install_signal_handlers(collector.stop)
        web_stop = collector.stop_event
        web_thread = threading.Thread(
            target=serve_dashboard,
            args=(db_path, args.host, args.port, web_stop),
            daemon=True,
        )
        web_thread.start()
        collector.run(sample_limit=args.samples)
        web_stop.set()
        web_thread.join(timeout=5)
        return 0

    if args.command == "web":
        serve_dashboard(db_path, args.host, args.port)
        return 0

    if args.command == "summary":
        print_summary(db_path)
        return 0

    if args.command == "write-plist":
        write_launchd_plist(args.path, db_path, args.port, args.interval)
        print(args.path)
        return 0

    return 2


def install_signal_handlers(stop_func: Any) -> None:
    def handler(signum: int, frame: Any) -> None:
        stop_func()

    signal.signal(signal.SIGTERM, handler)
    signal.signal(signal.SIGINT, handler)


if __name__ == "__main__":
    raise SystemExit(main())
