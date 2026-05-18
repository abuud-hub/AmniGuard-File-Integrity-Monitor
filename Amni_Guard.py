#!/usr/bin/env python3
"""
AmniGuard — Forensic-Aware File Integrity Monitoring Tool
=========================================================
Author  : Abdullahi Mohamed Abdi | TP073532 | APD3F2509CS(CYB)
Degree  : B.Sc. (Hons) Computer Science (Cybersecurity)
Supervisor: Dr. Julia Binti Juremi
APU, 2025

Architecture:
  Database        — SQLite + HMAC cryptographic chain hashing
  HashEngine      — SHA-256 file integrity hashing
  MetadataEngine  — OS stat, owner, PID attribution, timestomp detection
  AlertEngine     — Severity classifier (CRITICAL/HIGH/MEDIUM/LOW)
  FileWatcher     — watchdog real-time event observer
  LoginWindow     — Tkinter authentication screen
  AmniGuardApp    — Main GUI (5 tabs: Dashboard, Events, Timeline, Audit, Settings)
"""

import os
import sys
import json
import hashlib
import hmac as _hmac
import time
import sqlite3
import platform
import threading
import queue
import difflib
import subprocess
import shutil
import getpass
from datetime import datetime
from pathlib import Path
from collections import defaultdict, deque

import tkinter as tk
from tkinter import ttk, filedialog, scrolledtext, messagebox

import matplotlib
matplotlib.use("TkAgg")
from matplotlib.figure import Figure
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import matplotlib.patches as mpatches

# ── Optional dependency probes ─────────────────────────────────────────────
try:
    import psutil
    PSUTIL_OK = True
except ImportError:
    PSUTIL_OK = False

# winsound ships with Python on Windows; on macOS/Linux this import simply
# fails and the app continues without sound (the sound helper is wrapped
# in a try/except so a missing module is not fatal).
try:
    import winsound
    WINSOUND_OK = True
except ImportError:
    WINSOUND_OK = False

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler as _WDHandler
    WATCHDOG_OK = True
except ImportError:
    WATCHDOG_OK = False
    _WDHandler = object           # graceful fallback base

try:
    from PIL import Image, ExifTags                                   # noqa: F401
    PIL_OK = True
except ImportError:
    PIL_OK = False

try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors as rl_colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        PageBreak, KeepTogether,
    )
    REPORTLAB_OK = True
except ImportError:
    REPORTLAB_OK = False

PLATFORM = platform.system()     # 'Windows' | 'Linux' | 'Darwin'

WIN32_OK = False
if PLATFORM == "Windows":
    try:
        import win32security, win32api  # noqa: F401
        WIN32_OK = True
    except ImportError:
        pass

# `exiftool` (Phil Harvey) — optional authoritative metadata extractor
EXIFTOOL_PATH = shutil.which("exiftool")


# ══════════════════════════════════════════════════════════════════════════
#  BRAND ASSETS  —  resolves logo/icon paths in both dev and PyInstaller
# ══════════════════════════════════════════════════════════════════════════
def asset_path(name):
    """Return the absolute path to a bundled asset.

    Works in two modes:
      * Source checkout: looks for ./assets/<name> next to this script.
      * PyInstaller frozen exe: assets are unpacked to sys._MEIPASS at
        runtime, so we resolve against that root instead.

    Returns the path even if the file is missing; the caller is expected
    to handle FileNotFoundError gracefully so a missing asset never
    crashes the app.
    """
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        base = sys._MEIPASS                              # type: ignore[attr-defined]
    else:
        base = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, "assets", name)


def apply_window_icon(tk_root):
    """Best-effort: paint the AmniGuard icon on a Tk window.

    Tries iconbitmap(.ico) first (native Windows path → shows in taskbar
    + alt-tab), then falls back to iconphoto(.png) for non-Windows or
    when the .ico is missing. Silently no-ops if every attempt fails so
    a missing/corrupt asset can never block the GUI from opening.
    """
    ico = asset_path("amniguard_icon.ico")
    if os.path.exists(ico):
        try:
            tk_root.iconbitmap(default=ico)
            return
        except tk.TclError:
            pass
    png = asset_path("amniguard_logo.png")
    if os.path.exists(png):
        try:
            img = tk.PhotoImage(file=png)
            tk_root.iconphoto(True, img)
            tk_root._icon_ref = img                      # keep ref alive
        except tk.TclError:
            pass


# ══════════════════════════════════════════════════════════════════════════
#  DATABASE  —  SQLite + HMAC-SHA256 cryptographic chain
# ══════════════════════════════════════════════════════════════════════════
class Database:
    DB_FILE  = "amniguard.db"
    HMAC_KEY = b"AmniGuard_FYP_TP073532_ChainKey_2025"

    def __init__(self):
        self.conn = sqlite3.connect(self.DB_FILE, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self._lock = threading.Lock()
        self._init_schema()

    # ── Schema ──────────────────────────────────────────────────────────
    def _init_schema(self):
        with self._lock:
            self.conn.executescript("""
                CREATE TABLE IF NOT EXISTS users (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    username      TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role          TEXT DEFAULT 'analyst',
                    created_at    TEXT DEFAULT (datetime('now'))
                );
                CREATE TABLE IF NOT EXISTS baselines (
                    id               INTEGER PRIMARY KEY AUTOINCREMENT,
                    file_path        TEXT UNIQUE NOT NULL,
                    sha256_hash      TEXT NOT NULL,
                    file_size        INTEGER,
                    permissions      TEXT,
                    owner            TEXT,
                    content_snapshot TEXT,                     -- text-file body (line-diff source)
                    exif_json        TEXT,                     -- EXIF / tag metadata snapshot
                    created_at       TEXT DEFAULT (datetime('now')),
                    updated_at       TEXT DEFAULT (datetime('now'))
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    id             INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp      TEXT NOT NULL,
                    event_type     TEXT NOT NULL,
                    file_path      TEXT NOT NULL,
                    file_name      TEXT,
                    file_extension TEXT,
                    old_hash       TEXT,
                    new_hash       TEXT,
                    file_owner     TEXT,
                    pid            TEXT,
                    process_name   TEXT,
                    command_line   TEXT,
                    severity       TEXT DEFAULT 'LOW',
                    diff_summary   TEXT,
                    deleted_lines  TEXT,
                    added_lines    TEXT,
                    metadata_diff  TEXT,
                    metadata_json  TEXT,
                    chain_hash     TEXT NOT NULL,
                    logged_by      TEXT DEFAULT 'SYSTEM'
                );
                CREATE TABLE IF NOT EXISTS user_actions (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp  TEXT DEFAULT (datetime('now')),
                    username   TEXT,
                    action     TEXT,
                    detail     TEXT,
                    chain_hash TEXT
                );
                CREATE TABLE IF NOT EXISTS watch_paths (
                    id       INTEGER PRIMARY KEY AUTOINCREMENT,
                    path     TEXT UNIQUE NOT NULL,
                    added_at TEXT DEFAULT (datetime('now')),
                    added_by TEXT
                );
            """)
            # ── Forward-compatible migrations (adds new cols to legacy DBs) ──
            self._migrate([
                ("baselines",    "content_snapshot", "TEXT"),
                ("baselines",    "exif_json",        "TEXT"),
                ("audit_events", "file_name",        "TEXT"),
                ("audit_events", "file_extension",   "TEXT"),
                ("audit_events", "process_name",     "TEXT"),
                ("audit_events", "command_line",     "TEXT"),
                ("audit_events", "diff_summary",     "TEXT"),
                ("audit_events", "deleted_lines",    "TEXT"),
                ("audit_events", "added_lines",      "TEXT"),
                ("audit_events", "metadata_diff",    "TEXT"),
            ])
            self.conn.commit()
        self._seed_admin()

    def _migrate(self, cols):
        c = self.conn.cursor()
        for table, col, coltype in cols:
            existing = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
            if col not in existing:
                try:
                    c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {coltype}")
                except sqlite3.OperationalError:
                    pass

    def _seed_admin(self):
        c = self.conn.cursor()
        c.execute("SELECT COUNT(*) FROM users")
        if c.fetchone()[0] == 0:
            pwd = hashlib.sha256("admin123".encode()).hexdigest()
            c.execute(
                "INSERT OR IGNORE INTO users (username,password_hash,role) VALUES (?,?,?)",
                ("admin", pwd, "admin")
            )
            self.conn.commit()

    # ── Chain hashing ────────────────────────────────────────────────────
    def _chain(self, table, prev, event_str):
        msg = (prev + event_str).encode()
        return _hmac.new(self.HMAC_KEY, msg, hashlib.sha256).hexdigest()

    def _last_chain(self, table="audit_events"):
        c = self.conn.cursor()
        c.execute(f"SELECT chain_hash FROM {table} ORDER BY id DESC LIMIT 1")
        row = c.fetchone()
        return row[0] if row else "GENESIS_BLOCK"

    def verify_chain(self):
        """Traverse the entire chain. Returns (True, None) or (False, broken_id)."""
        c = self.conn.cursor()
        c.execute(
            "SELECT id, timestamp, event_type, file_path, new_hash, chain_hash "
            "FROM audit_events ORDER BY id"
        )
        prev = "GENESIS_BLOCK"
        for row in c.fetchall():
            id_, ts, etype, fpath, nhash, stored = row
            event_str = f"{ts}{etype}{fpath}{nhash or ''}"
            expected  = self._chain("audit_events", prev, event_str)
            if expected != stored:
                return False, id_
            prev = stored
        return True, None

    # ── Auth ─────────────────────────────────────────────────────────────
    def authenticate(self, username, password):
        pwd = hashlib.sha256(password.encode()).hexdigest()
        c   = self.conn.cursor()
        c.execute(
            "SELECT id,username,role FROM users WHERE username=? AND password_hash=?",
            (username, pwd)
        )
        row = c.fetchone()
        return {"id": row[0], "username": row[1], "role": row[2]} if row else None

    def create_user(self, username, password, role="analyst"):
        try:
            pwd = hashlib.sha256(password.encode()).hexdigest()
            with self._lock:
                self.conn.execute(
                    "INSERT INTO users (username,password_hash,role) VALUES (?,?,?)",
                    (username, pwd, role)
                )
                self.conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False

    # ── Baselines ─────────────────────────────────────────────────────────
    def save_baseline(self, path, sha256, size, perms, owner,
                      content_snapshot=None, exif_json=None):
        with self._lock:
            self.conn.execute("""
                INSERT INTO baselines
                  (file_path,sha256_hash,file_size,permissions,owner,
                   content_snapshot,exif_json)
                VALUES (?,?,?,?,?,?,?)
                ON CONFLICT(file_path) DO UPDATE SET
                    sha256_hash      = excluded.sha256_hash,
                    file_size        = excluded.file_size,
                    permissions      = excluded.permissions,
                    owner            = excluded.owner,
                    content_snapshot = excluded.content_snapshot,
                    exif_json        = excluded.exif_json,
                    updated_at       = datetime('now')
            """, (path, sha256, size, perms, owner, content_snapshot, exif_json))
            self.conn.commit()

    def get_baseline(self, path):
        c = self.conn.cursor()
        c.execute(
            "SELECT sha256_hash,file_size,permissions,owner,"
            "content_snapshot,exif_json "
            "FROM baselines WHERE file_path=?", (path,)
        )
        row = c.fetchone()
        if not row:
            return None
        return {
            "hash":        row[0],
            "size":        row[1],
            "permissions": row[2],
            "owner":       row[3],
            "content":     row[4],
            "exif":        row[5],
        }

    def delete_baseline(self, path):
        with self._lock:
            self.conn.execute("DELETE FROM baselines WHERE file_path=?", (path,))
            self.conn.commit()

    def count_baselines(self):
        return self.conn.execute("SELECT COUNT(*) FROM baselines").fetchone()[0]

    # ── Events ────────────────────────────────────────────────────────────
    def log_event(self, etype, fpath, old_h, new_h, owner, pid, severity,
                  meta_json, logged_by="SYSTEM",
                  file_name=None, file_extension=None,
                  process_name=None, command_line=None,
                  diff_summary=None, deleted_lines=None, added_lines=None,
                  metadata_diff=None):
        ts         = datetime.now().isoformat()
        event_str  = f"{ts}{etype}{fpath}{new_h or ''}"
        prev       = self._last_chain()
        chain_hash = self._chain("audit_events", prev, event_str)
        if file_name is None:
            file_name = os.path.basename(fpath or "")
        if file_extension is None:
            file_extension = os.path.splitext(fpath or "")[1]
        with self._lock:
            cur = self.conn.execute("""
                INSERT INTO audit_events
                (timestamp,event_type,file_path,file_name,file_extension,
                 old_hash,new_hash,file_owner,pid,process_name,command_line,
                 severity,diff_summary,deleted_lines,added_lines,
                 metadata_diff,metadata_json,chain_hash,logged_by)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (ts, etype, fpath, file_name, file_extension,
                  old_h, new_h, owner, pid, process_name, command_line,
                  severity, diff_summary, deleted_lines, added_lines,
                  metadata_diff, meta_json, chain_hash, logged_by))
            new_id = cur.lastrowid
            self.conn.commit()
        return new_id

    def get_events(self, limit=300):
        return self.conn.execute("""
            SELECT id,timestamp,event_type,file_path,old_hash,new_hash,
                   file_owner,pid,severity,metadata_json,
                   file_name,file_extension,process_name,command_line,
                   diff_summary,deleted_lines,added_lines,metadata_diff
            FROM audit_events ORDER BY id DESC LIMIT ?
        """, (limit,)).fetchall()

    def get_event_full(self, event_id):
        return self.conn.execute("""
            SELECT id,timestamp,event_type,file_path,file_name,file_extension,
                   old_hash,new_hash,file_owner,pid,process_name,command_line,
                   severity,diff_summary,deleted_lines,added_lines,
                   metadata_diff,metadata_json
            FROM audit_events WHERE id=?
        """, (event_id,)).fetchone()

    def count_by_severity(self):
        rows = self.conn.execute(
            "SELECT severity, COUNT(*) FROM audit_events GROUP BY severity"
        ).fetchall()
        return {r[0]: r[1] for r in rows}

    def events_for_chart(self):
        return self.conn.execute("""
            SELECT date(timestamp), event_type, COUNT(*)
            FROM audit_events
            GROUP BY date(timestamp), event_type
            ORDER BY date(timestamp)
        """).fetchall()

    # ── User Actions ──────────────────────────────────────────────────────
    def log_action(self, username, action, detail=""):
        ts        = datetime.now().isoformat()
        event_str = f"{ts}{username}{action}{detail}"
        prev      = self._last_chain("user_actions")
        chain     = self._chain("user_actions", prev, event_str)
        with self._lock:
            self.conn.execute(
                "INSERT INTO user_actions (username,action,detail,chain_hash) VALUES (?,?,?,?)",
                (username, action, detail, chain)
            )
            self.conn.commit()

    def get_actions(self, limit=200):
        return self.conn.execute(
            "SELECT timestamp,username,action,detail FROM user_actions ORDER BY id DESC LIMIT ?",
            (limit,)
        ).fetchall()

    # ── Watch Paths ───────────────────────────────────────────────────────
    def add_path(self, path, by="admin"):
        try:
            with self._lock:
                self.conn.execute(
                    "INSERT INTO watch_paths (path,added_by) VALUES (?,?)", (path, by)
                )
                self.conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False

    def remove_path(self, path):
        with self._lock:
            self.conn.execute("DELETE FROM watch_paths WHERE path=?", (path,))
            self.conn.commit()

    def get_paths(self):
        return [r[0] for r in self.conn.execute("SELECT path FROM watch_paths").fetchall()]


# ══════════════════════════════════════════════════════════════════════════
#  HASH ENGINE  —  SHA-256 file fingerprinting
# ══════════════════════════════════════════════════════════════════════════
class HashEngine:
    @staticmethod
    def sha256(filepath):
        try:
            h = hashlib.sha256()
            with open(filepath, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except (PermissionError, FileNotFoundError, OSError):
            return None


# ══════════════════════════════════════════════════════════════════════════
#  METADATA ENGINE  —  attribution + timestomp detection
# ══════════════════════════════════════════════════════════════════════════
class MetadataEngine:

    @staticmethod
    def get_owner(filepath):
        """Resolve file owner — cross-platform."""
        if PLATFORM == "Windows" and WIN32_OK:
            try:
                import win32security
                sd   = win32security.GetFileSecurity(
                    filepath, win32security.OWNER_SECURITY_INFORMATION)
                sid  = sd.GetSecurityDescriptorOwner()
                name, domain, _ = win32security.LookupAccountSid(None, sid)
                return f"{domain}\\{name}"
            except Exception:
                pass
        try:
            import pwd
            return pwd.getpwuid(os.stat(filepath).st_uid).pw_name
        except Exception:
            try:
                return str(os.stat(filepath).st_uid)
            except Exception:
                return "UNKNOWN"

    @staticmethod
    def get_pid(filepath):
        """Legacy shim — accurate attribution is done by AttributionEngine."""
        return AttributionEngine.attribute(filepath).get("pid", "N/A")

    @staticmethod
    def timestomp_check(filepath):
        """
        Detect timestomping.
        Classic indicator: mtime (last write) is OLDER than ctime (inode change / creation).
        On NTFS this maps to $STANDARD_INFORMATION vs $FILE_NAME discrepancy.
        """
        result = {
            "suspected": False,
            "indicator": "",
            "mtime": None,
            "ctime": None,
        }
        try:
            st = os.stat(filepath)
            mt = datetime.fromtimestamp(st.st_mtime)
            ct = datetime.fromtimestamp(st.st_ctime)
            result["mtime"] = mt.isoformat()
            result["ctime"] = ct.isoformat()

            # mtime predates ctime by more than 60 s → classic exfil / stomp indicator
            diff = (ct - mt).total_seconds()
            if diff > 60:
                result["suspected"] = True
                result["indicator"] = (
                    f"$SI mtime ({mt.strftime('%Y-%m-%d %H:%M:%S')}) "
                    f"predates ctime ({ct.strftime('%Y-%m-%d %H:%M:%S')}) "
                    f"by {int(diff)}s — possible timestomping"
                )
        except Exception:
            pass
        return result

    @classmethod
    def extract(cls, filepath):
        meta = {
            "platform":    PLATFORM,
            "owner":       "UNKNOWN",
            "permissions": "???",
            "size_bytes":  0,
            "mtime":       None,
            "ctime":       None,
            "atime":       None,
            "pid":         "N/A",
            "timestomp":   {},
        }
        try:
            st = os.stat(filepath)
            meta["size_bytes"]  = st.st_size
            meta["permissions"] = oct(st.st_mode)[-4:]
            meta["mtime"]       = datetime.fromtimestamp(st.st_mtime).isoformat()
            meta["ctime"]       = datetime.fromtimestamp(st.st_ctime).isoformat()
            meta["atime"]       = datetime.fromtimestamp(st.st_atime).isoformat()
            meta["owner"]       = cls.get_owner(filepath)
        except Exception as e:
            meta["error"] = str(e)

        meta["pid"]      = cls.get_pid(filepath)
        meta["timestomp"] = cls.timestomp_check(filepath)
        return meta


# ══════════════════════════════════════════════════════════════════════════
#  DIFF ENGINE  —  text-file line-level diff (FIX 2)
# ══════════════════════════════════════════════════════════════════════════
class DiffEngine:
    TEXT_EXTS = {
        ".txt", ".log", ".ini", ".cfg", ".conf", ".json", ".xml",
        ".yml", ".yaml", ".md", ".csv", ".tsv",
        ".py", ".js", ".ts", ".html", ".htm", ".css", ".sh",
        ".bat", ".ps1", ".sql", ".rb", ".go", ".rs", ".c", ".cpp",
        ".h", ".hpp", ".java", ".cs", ".php", ".env",
    }
    MAX_BYTES = 5 * 1024 * 1024   # skip >5 MB to protect the worker
    MAX_LINES_IN_DB = 120         # keep DB rows small

    @classmethod
    def is_text_file(cls, path):
        ext = os.path.splitext(path)[1].lower()
        if ext in cls.TEXT_EXTS:
            return True
        # Heuristic for extensionless / unknown: peek 2 KB for NUL bytes
        try:
            if os.path.getsize(path) > cls.MAX_BYTES:
                return False
            with open(path, "rb") as f:
                sample = f.read(2048)
            if not sample:
                return True
            if b"\x00" in sample:
                return False
            sample.decode("utf-8")
            return True
        except Exception:
            return False

    @staticmethod
    def read_text(path):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                return f.read()
        except Exception:
            return None

    @classmethod
    def diff(cls, old_text, new_text, path=""):
        """
        Return (summary_str, deleted_lines_str, added_lines_str, unified_patch)
        — fields are None if diff not applicable.
        """
        if old_text is None and new_text is None:
            return None, None, None, None
        old_lines = (old_text or "").splitlines()
        new_lines = (new_text or "").splitlines()

        added, deleted = [], []
        sm = difflib.SequenceMatcher(a=old_lines, b=new_lines, autojunk=False)
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == "delete" or tag == "replace":
                for offset, line in enumerate(old_lines[i1:i2]):
                    deleted.append(f"L{i1 + offset + 1}: {line}")
            if tag == "insert" or tag == "replace":
                for offset, line in enumerate(new_lines[j1:j2]):
                    added.append(f"L{j1 + offset + 1}: {line}")

        if not added and not deleted:
            return None, None, None, None

        summary = (
            f"{len(added)} line(s) added, "
            f"{len(deleted)} line(s) removed "
            f"(old: {len(old_lines)} → new: {len(new_lines)})"
        )

        unified = "\n".join(difflib.unified_diff(
            old_lines, new_lines,
            fromfile=f"a/{os.path.basename(path)}",
            tofile=f"b/{os.path.basename(path)}",
            lineterm="", n=2
        ))

        cap = cls.MAX_LINES_IN_DB
        return (
            summary,
            "\n".join(deleted[:cap]),
            "\n".join(added[:cap]),
            unified[:20_000],
        )


# ══════════════════════════════════════════════════════════════════════════
#  EXIF / METADATA DIFF ENGINE  —  image + file tag diffs (FIX 4)
# ══════════════════════════════════════════════════════════════════════════
class ExifEngine:
    IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".tif", ".tiff",
                  ".bmp", ".gif", ".webp", ".heic", ".nef", ".cr2", ".arw"}
    # Other formats whose metadata is forensically interesting and that
    # exiftool can parse. Keep this conservative — every entry pays the
    # cost of a subprocess spawn per event.
    DOC_EXTS = {".pdf", ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt",
                ".odt", ".epub", ".mp3", ".mp4", ".mov", ".avi", ".mkv",
                ".wav", ".flac"}
    METADATA_EXTS = IMAGE_EXTS | DOC_EXTS

    @classmethod
    def supports(cls, path):
        return os.path.splitext(path)[1].lower() in cls.IMAGE_EXTS

    @classmethod
    def has_metadata(cls, path):
        return os.path.splitext(path)[1].lower() in cls.METADATA_EXTS

    @classmethod
    def extract(cls, path):
        """Return a flat dict of metadata. Prefer exiftool; fall back to Pillow.
        Skips files whose extension is not known to carry metadata — running
        exiftool on every text/code file would burn ~300ms of subprocess
        overhead per event for zero useful information."""
        data = {}
        if not cls.has_metadata(path):
            return data
        # 1) exiftool (authoritative, knows thousands of tags)
        if EXIFTOOL_PATH:
            try:
                out = subprocess.run(
                    [EXIFTOOL_PATH, "-j", "-n", "-fast2", "-api", "largefilesupport=1", path],
                    capture_output=True, timeout=6,
                    creationflags=(0x08000000 if PLATFORM == "Windows" else 0),  # no console
                )
                if out.returncode == 0 and out.stdout.strip():
                    parsed = json.loads(out.stdout)
                    if isinstance(parsed, list) and parsed:
                        data = {k: v for k, v in parsed[0].items()
                                if k not in ("SourceFile", "Directory",
                                             "FileAccessDate", "FileInodeChangeDate",
                                             "FileModifyDate", "FilePermissions")}
                        return data
            except Exception:
                pass
        # 2) Pillow fallback (EXIF only, images only)
        if PIL_OK and cls.supports(path):
            try:
                with Image.open(path) as img:
                    exif = img.getexif() or {}
                    for tag_id, value in exif.items():
                        tag = ExifTags.TAGS.get(tag_id, f"Tag_0x{tag_id:04X}")
                        try:
                            data[tag] = (value.decode(errors="replace")
                                         if isinstance(value, bytes) else value)
                        except Exception:
                            data[tag] = repr(value)
                    if getattr(img, "info", None):
                        for k, v in img.info.items():
                            if isinstance(v, (str, int, float)):
                                data[f"Info.{k}"] = v
            except Exception:
                pass
        return data

    @staticmethod
    def _primitive(v):
        try:
            json.dumps(v)
            return v
        except Exception:
            return str(v)

    @classmethod
    def diff(cls, old_meta, new_meta):
        """Structured diff of two metadata dicts. Returns dict or None."""
        old_meta = old_meta or {}
        new_meta = new_meta or {}
        if not old_meta and not new_meta:
            return None
        changes = {}
        for k in set(old_meta) | set(new_meta):
            ov = cls._primitive(old_meta.get(k))
            nv = cls._primitive(new_meta.get(k))
            if ov != nv:
                changes[k] = {"old": ov, "new": nv}
        return changes or None


# ══════════════════════════════════════════════════════════════════════════
#  ATTRIBUTION ENGINE  —  accurate process correlation (FIX 3)
# ══════════════════════════════════════════════════════════════════════════
class AttributionEngine:
    """
    Correlates a filesystem event with the *actual* process that caused it.

    The naive `psutil.open_files()` scan misses short-lived processes like
    `exiftool`, `notepad.exe /save`, or `cp`. We compensate by running a
    continuous background sampler that records, for every process seen in
    the last SAMPLE_WINDOW seconds:
        • pid, name, exe, cmdline, username, create_time
        • open files (path set) at sample time

    On a file event we then pick the best candidate using a scoring
    function (cmdline-contains-filename > very-recent-start > file-open).
    """

    SAMPLE_INTERVAL = 0.25     # seconds between snapshots
    SAMPLE_WINDOW   = 6.0      # keep samples this long
    _lock = threading.Lock()
    _samples = deque()          # list of (ts, [proc_snapshots])
    _started = False

    # Common self-process / filesystem-noise names to down-weight
    _SELF_NOISE = {"python.exe", "python", "pythonw.exe", "pythonw",
                   "explorer.exe", "searchapp.exe", "searchui.exe",
                   "system", "systemd", "svchost.exe", "mdworker",
                   "antimalware service executable", "msmpeng.exe",
                   "mssense.exe", "compattelrunner.exe"}

    # Real, purpose-built file-mutation tools (editors, metadata utilities,
    # media tools, archivers). When one of these processes shows concrete
    # evidence for a file event, it OUTRANKS any shell that also shows
    # evidence — `powershell.exe -Command "& exiftool ..."` produces TWO
    # candidate processes (the shell and exiftool), and we want the real
    # tool to win the attribution.
    _REAL_TOOLS = {"exiftool", "notepad", "notepad++", "wordpad", "code",
                   "sublime_text", "vim", "nano", "vi", "nvim", "emacs",
                   "atom", "gedit", "kate",
                   "winword", "excel", "powerpnt", "acrord32",
                   "photoshop", "gimp", "paint", "mspaint", "irfanview",
                   "ffmpeg", "imagemagick", "magick", "convert", "mogrify",
                   "7z", "7zfm", "winrar", "tar", "zip"}

    # Generic shells / command-line wrappers — used as a FALLBACK only,
    # when no real-tool candidate scored above zero. Confidence for a
    # shell-only attribution is capped at MEDIUM (never HIGH) because
    # shells routinely host other tools whose own process is the true
    # actor. A shell match still earns evidence credit, just at a much
    # smaller secondary bonus than a real tool.
    _SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "bash", "sh",
               "cp", "mv", "rm", "echo", "type", "copy", "xcopy",
               "robocopy", "sed", "awk", "tee"}

    # Back-compat alias for any external code that still references the
    # old combined hint set.
    _TOOL_HINTS = _REAL_TOOLS | _SHELLS

    @classmethod
    def start(cls):
        if cls._started or not PSUTIL_OK:
            return
        cls._started = True
        t = threading.Thread(target=cls._sampler_loop, daemon=True, name="ProcSampler")
        t.start()

    @classmethod
    def _sampler_loop(cls):
        while True:
            try:
                snap = cls._snapshot()
                now  = time.time()
                with cls._lock:
                    cls._samples.append((now, snap))
                    cutoff = now - cls.SAMPLE_WINDOW
                    while cls._samples and cls._samples[0][0] < cutoff:
                        cls._samples.popleft()
            except Exception:
                pass
            time.sleep(cls.SAMPLE_INTERVAL)

    @classmethod
    def _snapshot(cls):
        """Take a fast process snapshot.

        We deliberately do NOT call psutil.Process.open_files() in bulk —
        on Windows it can take hundreds of milliseconds per process when AV
        is active, and a 300-process system would take 15+ seconds for one
        snapshot. That blows the SAMPLE_INTERVAL budget and the sampler
        falls behind, leaving the cache empty when attribute() runs.

        Instead we capture only the cheap psutil fields (pid/name/exe/
        cmdline/username/create_time). All real-world CLI writers we
        actually need to attribute pass the file path on their command
        line — Set-Content, exiftool, Move-Item, cp, mv, copy, code <f>,
        notepad <f>, etc. — so the cmdline-match scoring path catches
        them without needing open_files at all. open_files() can be done
        opportunistically per-PID in attribute() if cmdline misses."""
        snap = []
        for p in psutil.process_iter(
                ["pid", "name", "exe", "cmdline", "username", "create_time"]):
            try:
                info = p.info.copy()
                info["open_files"] = []
                snap.append(info)
            except Exception:
                pass
        return snap

    # ── Scoring ────────────────────────────────────────────────────────────
    @classmethod
    def _classify_process(cls, name):
        """Return ("real_tool"|"shell"|"other", matched_hint_or_None).

        Sorts hints by length descending so the most specific match wins
        (e.g. 'powershell.exe' beats 'sh', 'mspaint' beats 'paint').
        Real-tool hints are checked first so a real tool on PATH never
        gets misclassified as a shell.
        """
        if not name:
            return "other", None
        for hint in sorted(cls._REAL_TOOLS, key=len, reverse=True):
            if hint in name:
                return "real_tool", hint
        for hint in sorted(cls._SHELLS, key=len, reverse=True):
            if hint in name:
                return "shell", hint
        return "other", None

    @classmethod
    def _score(cls, proc, filepath, now):
        """
        A process must produce concrete file evidence (cmdline references the
        path, or the process currently has the file open) before any other
        signal counts. Without that linkage, ambient processes — even ones
        on the tool-hint list — score 0 and won't be picked.

        Real tools (exiftool, notepad, ffmpeg, ...) earn a +30 secondary
        bonus once evidence is established; shells (powershell.exe, cmd.exe,
        bash, ...) earn only +5. The picker in `attribute()` then *strictly*
        prefers any positive-scoring real tool over any shell candidate, so
        a `powershell.exe -Command "& exiftool ..."` invocation correctly
        attributes to exiftool.exe rather than the shell wrapper.

        This stops "powershell.exe was running so the change is from
        powershell" false attributions.
        """
        name = (proc.get("name") or "").lower().strip()
        cmd  = " ".join(proc.get("cmdline") or []).lower()
        age  = now - (proc.get("create_time") or 0)
        if not name:
            return 0, [], "other"

        kind, hint = cls._classify_process(name)

        score = 0
        reasons = []
        evidence = False     # must be True before secondary signals count

        # Strongest signal — cmdline references the exact file (any form)
        fp = filepath.lower()
        bn = os.path.basename(fp).lower()
        if bn and bn in cmd:
            score += 80
            evidence = True
            reasons.append(f"cmdline references '{bn}'")
        elif fp in cmd:
            score += 70
            evidence = True
            reasons.append("cmdline references full path")

        # Process currently has the file open
        if any(os.path.normcase(of) == os.path.normcase(filepath)
               for of in (proc.get("open_files") or [])):
            score += 50
            evidence = True
            reasons.append("file currently open by process")

        # Secondary signals — only credit when there is concrete evidence.
        # Real tools dominate over shells: +30 vs +5. The shell still gets
        # a tiny credit so it floats above pure-noise processes when no
        # real tool is in the candidate pool.
        if evidence:
            if kind == "real_tool":
                score += 30
                reasons.append(f"known tool ({hint})")
            elif kind == "shell":
                score += 5
                reasons.append(f"shell wrapper ({hint})")
            if 0 <= age <= 2.0:
                score += 15
                reasons.append(f"started {age:.1f}s ago")
            elif 0 <= age <= cls.SAMPLE_WINDOW:
                score += 5
                reasons.append(f"started {age:.1f}s ago")

        # Self-noise penalty applies regardless — distinguishes AmniGuard's
        # own python process from a separate user-launched python script.
        if name in cls._SELF_NOISE:
            score -= 25
            reasons.append(f"self/noise process ({name})")

        return score, reasons, kind

    @classmethod
    def _confidence_label(cls, score, has_cmdline_match, has_open_file,
                          kind="other", fallback=False):
        """Map a winning score + evidence type to a human confidence band.

        High   — a real tool with concrete file evidence (cmdline OR open-
                 file). Direct execution of a purpose-built utility is the
                 strongest signal we can get without kernel-level tracing.
        Medium — shell-mediated execution with file evidence, OR a non-
                 tool process scoring high enough on the legacy ladder.
                 Shells are capped here per the attribution-priority rule:
                 even a shell with file evidence is never HIGH because the
                 real actor may be a child process the shell spawned.
        Low    — fallback paths: self-process attribution, or any scored
                 process below the medium threshold.
        """
        if fallback:
            return "low"
        if kind == "real_tool" and (has_cmdline_match or has_open_file):
            return "high"
        if kind == "shell" and (has_cmdline_match or has_open_file):
            return "medium"
        if score >= 100 and (has_cmdline_match or has_open_file):
            return "high"
        if score >= 50 and (has_cmdline_match or has_open_file):
            return "medium"
        if score > 0:
            return "low"
        return "unknown"

    @classmethod
    def attribute(cls, filepath):
        """Find the most likely process that touched `filepath` recently."""
        result = {
            "pid":          "N/A",
            "process_name": "Unknown process",
            "command_line": "",
            "exe":          "",
            "username":     "",
            "reasons":      [],
            "confidence":   "unknown",
            "summary":      "Attribution unavailable",
            "candidates":   [],
        }
        if not PSUTIL_OK:
            result["process_name"] = "Unknown process (psutil not installed)"
            result["summary"]      = "psutil not installed — attribution disabled"
            return result

        # Flatten recent snapshots, keyed by pid (latest wins per pid).
        # The background sampler refreshes them every SAMPLE_INTERVAL seconds.
        now = time.time()
        procs = {}
        with cls._lock:
            samples = list(cls._samples)
        for _, snap in samples:
            for p in snap:
                procs[p.get("pid")] = p

        # Live fallback for short-lived processes: if no sampled process has a
        # cmdline reference to the file, take ONE fresh process_iter snapshot.
        # This is cheap (no open_files()) — only adds ~10-30 ms — and catches
        # writers like `Set-Content` or `exiftool` whose start-to-exit window
        # was shorter than SAMPLE_INTERVAL and got missed by the sampler.
        bn = os.path.basename(filepath).lower()
        fp = filepath.lower()
        any_cmdline_hit = any(
            bn and bn in " ".join(p.get("cmdline") or []).lower()
            or fp in " ".join(p.get("cmdline") or []).lower()
            for p in procs.values()
        )
        if not any_cmdline_hit:
            try:
                for p in psutil.process_iter(
                        ["pid", "name", "exe", "cmdline",
                         "username", "create_time"]):
                    info = p.info.copy()
                    info["open_files"] = []
                    procs[info.get("pid")] = info
            except Exception:
                pass

        # Score every process. We keep the full scored list so the picker
        # can apply the real-tool > shell priority rule below.
        scored = []      # list of (score, proc, reasons, kind)
        for p in procs.values():
            s, r, k = cls._score(p, filepath, now)
            if s > 0:
                scored.append((s, p, r, k))

        # ── Priority pick ─────────────────────────────────────────────
        # Rule: if ANY real-tool process scored above zero, the highest-
        # scoring real tool wins — even if a shell scored higher. This
        # fixes the `powershell.exe -Command "& exiftool ..."` case where
        # both processes have a cmdline reference to the file but the
        # actual mutator is exiftool, not the shell wrapper.
        real_picks = [t for t in scored if t[3] == "real_tool"]
        if real_picks:
            real_picks.sort(key=lambda x: x[0], reverse=True)
            best_score, best, best_reasons, best_kind = real_picks[0]
        elif scored:
            scored.sort(key=lambda x: x[0], reverse=True)
            best_score, best, best_reasons, best_kind = scored[0]
        else:
            best, best_score, best_reasons, best_kind = None, -10**9, [], "other"

        if best and best_score > 0:
            result["pid"]          = str(best.get("pid") or "")
            result["process_name"] = best.get("name") or "Unknown process"
            result["command_line"] = " ".join(best.get("cmdline") or [])
            result["exe"]          = best.get("exe") or ""
            result["username"]     = best.get("username") or ""
            result["reasons"]      = best_reasons
            result["kind"]         = best_kind
            joined = " ".join(best_reasons).lower()
            has_cmd  = "cmdline" in joined
            has_open = "currently open" in joined
            conf = cls._confidence_label(best_score, has_cmd, has_open,
                                         kind=best_kind)
            result["confidence"] = conf
            # Summary text — distinguishes the high-confidence direct-tool
            # case from the lower-confidence shell-fallback case so the UI
            # and reports can render an honest reason line.
            if best_kind == "real_tool" and has_cmd:
                result["summary"] = (
                    f"Direct tool execution (command-line match) — "
                    f"{result['process_name']}"
                )
            elif best_kind == "real_tool" and has_open:
                result["summary"] = (
                    f"Direct tool execution (open-file handle) — "
                    f"{result['process_name']}"
                )
            elif best_kind == "shell" and has_cmd:
                result["summary"] = (
                    f"Shell-mediated execution (command-line match, "
                    f"{conf} confidence) — {result['process_name']}"
                )
            elif best_kind == "shell" and has_open:
                result["summary"] = (
                    f"Shell-mediated execution (open-file handle, "
                    f"{conf} confidence) — {result['process_name']}"
                )
            else:
                if has_cmd:
                    primary = "command-line match"
                elif has_open:
                    primary = "open-file handle"
                else:
                    primary = "process correlation"
                result["summary"] = (
                    f"Detected via {primary} ({conf} confidence) — "
                    f"{result['process_name']}"
                )
        else:
            # No external writer linked the file by cmdline or open-handle.
            # If our own process appears in samples, surface it as a low-
            # confidence fallback rather than emitting a bare "Unknown".
            # This catches in-process writes (scripts, automation, the
            # validation harness) without falsely accusing ambient tools.
            cur_pid = os.getpid()
            cur = procs.get(cur_pid)
            if cur:
                result["pid"]          = str(cur_pid)
                result["process_name"] = cur.get("name") or "python"
                result["command_line"] = " ".join(cur.get("cmdline") or [])
                result["exe"]          = cur.get("exe") or ""
                result["username"]     = cur.get("username") or ""
                result["reasons"]      = [
                    "no external writer matched — defaulted to the AmniGuard "
                    "host process (low-confidence; the change may be from a "
                    "short-lived process not captured in samples)"
                ]
                result["confidence"] = "low"
                result["kind"]       = "other"
                result["summary"]    = (
                    f"Defaulted to host process (low confidence) — "
                    f"{result['process_name']}"
                )
            else:
                result["summary"] = "No process linkage found"

        # Keep top 5 candidates for the forensic popup. We sort with real
        # tools floated above shells (matching the picker rule) so the
        # forensic popup's candidate list reflects the same priority that
        # produced the winning attribution.
        def _candidate_key(t):
            s, _p, _r, k = t
            return (0 if k == "real_tool" else 1, -s)
        scored.sort(key=_candidate_key)
        for s, p, r, k in scored[:5]:
            result["candidates"].append({
                "pid": p.get("pid"),
                "name": p.get("name"),
                "cmdline": " ".join(p.get("cmdline") or []),
                "score": s,
                "reasons": r,
                "kind": k,
            })
        return result


# ══════════════════════════════════════════════════════════════════════════
#  ALERT ENGINE  —  severity classification
# ══════════════════════════════════════════════════════════════════════════
class AlertEngine:
    """
    Context-aware severity classification.

    `classify(...)` returns a (severity, reason) tuple. The reason is a
    short human-readable phrase that flows through the alert payload, the
    UI, and the reports — so an analyst can tell *why* something is
    flagged CRITICAL, not just that it is. Beyond simple path patterns,
    we weigh:

      • Deletion of a code/sensitive file that existed in baseline → CRITICAL
      • Bulk content removal: ≥ 70 % → CRITICAL, 30–70 % → HIGH
      • Sensitive file modification (configs, keys, auth) → HIGH
      • Metadata-only changes (EXIF / ACL / timestamps) → never CRITICAL
      • Timestomping → bumps LOW → HIGH (preserves prior behavior)
    """

    _CRITICAL = [
        "ntoskrnl", "lsass", "winlogon", "svchost", "smss",
        "/boot/", "/sbin/", "/bin/", "/lib/",
        ".key", ".pem", ".p12", ".pfx",
    ]
    _HIGH = [
        "/etc/", "hosts", ".conf", "sudoers", "passwd", "shadow",
        "web.config", "httpd.conf", "sshd_config", ".htaccess",
        "registry", ".ini",
    ]
    _MEDIUM = [
        ".log", ".evtx", "syslog", "auth.log", "audit",
        ".exe", ".dll", ".so", ".sh", ".py", ".bat", ".ps1",
    ]
    _CODE_EXTS = {
        ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
        ".go", ".rs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
        ".java", ".kt", ".kts", ".scala", ".groovy",
        ".rb", ".php", ".swift", ".cs", ".vb",
        ".sql", ".sh", ".bash", ".zsh", ".ps1", ".bat",
        ".lua", ".pl", ".r", ".m", ".mm",
        ".vue", ".svelte", ".ex", ".exs", ".clj", ".cljs", ".dart",
        ".html", ".css", ".scss", ".less", ".json", ".xml", ".md",
    }
    _SENSITIVE_EXTS = {
        ".conf", ".cfg", ".ini", ".yaml", ".yml", ".env", ".toml",
        ".key", ".pem", ".p12", ".pfx", ".crt", ".cer", ".keystore",
    }

    COLORS = {
        "CRITICAL": "#f85149",
        "HIGH":     "#d29922",
        "MEDIUM":   "#58a6ff",
        "LOW":      "#3fb950",
    }

    @classmethod
    def _matches(cls, fp, patterns):
        return any(p in fp for p in patterns)

    @classmethod
    def classify(cls, filepath, event_type, *, baseline_existed=False,
                 baseline_lines=0, new_lines=0,
                 deleted_lines_count=0, added_lines_count=0,
                 metadata_only=False, timestomp=False):
        fp   = (filepath or "").lower()
        ext  = os.path.splitext(fp)[1]
        name = os.path.basename(filepath or "") or (filepath or "?")

        is_code      = ext in cls._CODE_EXTS
        is_sensitive = (ext in cls._SENSITIVE_EXTS
                        or cls._matches(fp, cls._HIGH)
                        or cls._matches(fp, cls._CRITICAL))

        # 1. Critical system file patterns always win.
        if cls._matches(fp, cls._CRITICAL):
            if metadata_only:
                return ("MEDIUM",
                        f"Metadata-only change on critical system file: {name}")
            if event_type == "DELETED":
                return ("CRITICAL",
                        f"Critical system file deleted: {name}")
            return ("CRITICAL",
                    f"Change to critical system file: {name}")

        # 2. Metadata-only changes are capped at MEDIUM (never CRITICAL).
        if metadata_only:
            if cls._matches(fp, cls._HIGH) or ext in cls._SENSITIVE_EXTS:
                return ("MEDIUM",
                        f"Metadata-only change on sensitive file: {name}")
            return ("LOW",
                    f"Metadata-only change (EXIF / ACL / timestamps): {name}")

        # 3. Deletion — severity depends on whether the file mattered.
        if event_type == "DELETED":
            if is_code and baseline_existed:
                sev, reason = ("CRITICAL",
                               f"Code file deleted (baseline file: {name})")
            elif is_sensitive and baseline_existed:
                sev, reason = ("CRITICAL",
                               f"Sensitive file deleted: {name}")
            elif cls._matches(fp, cls._HIGH):
                sev, reason = ("CRITICAL",
                               f"Sensitive config file deleted: {name}")
            elif baseline_existed:
                sev, reason = ("HIGH",
                               f"Tracked file deleted: {name}")
            else:
                sev, reason = ("HIGH", f"File deleted: {name}")
            if timestomp and sev == "LOW":
                sev, reason = "HIGH", f"Timestomp + {reason}"
            return sev, reason

        # 4. Bulk content removal on MODIFIED — measured as NET reduction so
        #    a like-for-like rewrite (3 lines replaced with 3 different lines)
        #    isn't mis-flagged as 100 % removal. We only escalate when the
        #    file actually shrank by a meaningful fraction.
        if (event_type == "MODIFIED" and baseline_lines > 0
                and deleted_lines_count > 0):
            net_removed = max(0, baseline_lines - new_lines)
            pct = round((net_removed / baseline_lines) * 100)
            if pct >= 70:
                return ("CRITICAL",
                        f"{pct}% of file content removed "
                        f"({net_removed}/{baseline_lines} lines): {name}")
            if pct >= 30:
                return ("HIGH",
                        f"{pct}% of file content removed "
                        f"({net_removed}/{baseline_lines} lines): {name}")

        # 5. Sensitive file modification.
        if cls._matches(fp, cls._HIGH):
            sev, reason = ("HIGH",
                           f"Modification of sensitive config file: {name}")
            return sev, reason

        # 6. Code / log / binary modification (existing _MEDIUM patterns).
        if cls._matches(fp, cls._MEDIUM):
            sev, reason = ("MEDIUM",
                           f"Modification of tracked code/log/binary: {name}")
            if timestomp and sev == "LOW":
                sev, reason = "HIGH", f"Timestomp + {reason}"
            return sev, reason

        # 7. Default — normal document/text edit.
        sev = "LOW"
        verb = {"CREATED": "Created", "MODIFIED": "Modified",
                "MOVED": "Moved"}.get(event_type, event_type.title())
        reason = f"{verb} tracked file: {name}"
        if timestomp:
            sev, reason = "HIGH", f"Timestomp + {reason}"
        return sev, reason

    # Back-compat shim — preserves callers that only need the band.
    @classmethod
    def severity(cls, filepath, event_type):
        sev, _ = cls.classify(filepath, event_type)
        return sev


# ══════════════════════════════════════════════════════════════════════════
#  FILE WATCHER  —  watchdog real-time observer
# ══════════════════════════════════════════════════════════════════════════
class _EventHandler(_WDHandler):
    """
    watchdog handler — stays on the observer thread for <1 ms.

    All real work (dedup, coalescing, hashing, DB) happens downstream in
    `_Coalescer` and `_EventWorker`. We only micro-debounce here to squash
    the hail of sub-millisecond duplicate events that Windows fires during
    a single save (open → write → flush → close).
    """

    MICRO_DEBOUNCE = 0.04   # 40 ms

    def __init__(self, raw_q):
        if WATCHDOG_OK:
            super().__init__()
        self.raw_q = raw_q
        self._seen = {}

    def _debounce(self, key):
        now = time.monotonic()
        last = self._seen.get(key, 0)
        if now - last < self.MICRO_DEBOUNCE:
            return False
        self._seen[key] = now
        return True

    def _emit(self, etype, path, dest=None):
        if os.path.isdir(path):
            return
        if not self._debounce((path, etype)):
            return
        self.raw_q.put({
            "event_type": etype,
            "src_path":   path,
            "dest_path":  dest,
            "enqueued":   time.monotonic(),
        })

    def on_created(self, e):
        if not e.is_directory: self._emit("CREATED",  e.src_path)
    def on_modified(self, e):
        if not e.is_directory: self._emit("MODIFIED", e.src_path)
    def on_deleted(self, e):
        if not e.is_directory: self._emit("DELETED",  e.src_path)
    def on_moved(self, e):
        if not e.is_directory: self._emit("MOVED",    e.src_path, dest=e.dest_path)


# ══════════════════════════════════════════════════════════════════════════
#  EVENT COALESCER  (fixes repeated false MODIFIED, DELETE→CREATE rename)
# ══════════════════════════════════════════════════════════════════════════
class _Coalescer(threading.Thread):
    """
    Sits between the watchdog observer and the worker pool. Solves:

      • Save-storms — a single Ctrl+S in Notepad/VSCode fires ~5–15
        MODIFIED events in <200 ms. We buffer by path for QUIET_MS and
        only emit when the file has *stopped* changing.

      • DELETE+CREATE masquerading as rename — many editors "save" by
        writing a temp file, deleting the original, then renaming the
        temp over the original. We hold DELETEs for PAIR_MS; if a
        CREATE with the identical sha256 appears inside that window we
        collapse both into a single MOVED event.

      • Background noise after close — antivirus/Defender/Search may
        touch the handle after the user saved. We hash and suppress any
        event whose content hash is identical to the last one we logged
        for the same path within RECENT_MS.
    """

    QUIET_MS  = 350     # no activity on path this long → flush
    PAIR_MS   = 600     # delete+create correlation window
    RECENT_MS = 2500    # recent-hash dedup window
    TICK      = 0.08

    PRIORITY = {"DELETED": 4, "MOVED": 3, "CREATED": 2, "MODIFIED": 1}

    # Tool-private temp/swap/backup files. The user never edits these — they
    # are byproducts of editors and CLI tools (exiftool, vim, Office, 7z,
    # SQLite WAL/journal). Reporting them as user events buries the real
    # change in noise. The coalescer skips them at intake.
    _TOOL_TMP_PATTERNS = (
        "_exiftool_tmp",   # exiftool atomic-write helper
        "_original",       # exiftool backup
        ".swp",            # vim swap
        ".swx",
        ".swo",
        "~",               # vim/nano backup (suffix)
        ".tmp",            # generic
        "-wal",            # sqlite write-ahead log
        "-shm",            # sqlite shared-memory
        "-journal",        # sqlite rollback journal
        ".crdownload",     # chrome partial download
        ".part",           # firefox/wget partial
    )
    _TOOL_TMP_PREFIXES = (
        "~$",              # office lock files
        ".~lock.",         # libreoffice lock
    )

    @classmethod
    def _is_tool_tmp(cls, path):
        if not path:
            return False
        name = os.path.basename(path).lower()
        if not name:
            return False
        for pre in cls._TOOL_TMP_PREFIXES:
            if name.startswith(pre):
                return True
        for suf in cls._TOOL_TMP_PATTERNS:
            if name.endswith(suf):
                return True
        return False

    def __init__(self, raw_q, work_q, db, stop_evt):
        super().__init__(daemon=True, name="EventCoalescer")
        self.raw_q    = raw_q
        self.work_q   = work_q
        self.db       = db
        self.stop_evt = stop_evt

        self._pending      = {}   # path -> {type, first, last, dest, had_modify}
        self._pending_del  = {}   # path -> {at, old_hash, baseline_had}
        self._recent_hash  = {}   # path -> (hash, ts_monotonic)

    # ── public drain (called by stop() to flush pending on shutdown) ──
    def drain(self):
        now = time.monotonic()
        for p in list(self._pending):
            self._flush_path(p, now, force=True)
        for p in list(self._pending_del):
            self._emit_delete(p, self._pending_del.pop(p))

    def run(self):
        while not self.stop_evt.is_set():
            # Accept everything currently queued (bounded)
            deadline = time.monotonic() + self.TICK
            while time.monotonic() < deadline:
                try:
                    raw = self.raw_q.get(timeout=self.TICK)
                except queue.Empty:
                    break
                self._accept(raw)
            # Flush anything that's been quiet
            now = time.monotonic()
            for p in list(self._pending):
                if (now - self._pending[p]["last"]) * 1000 >= self.QUIET_MS:
                    self._flush_path(p, now)
            # Resolve pending deletes after PAIR_MS
            for p in list(self._pending_del):
                if (now - self._pending_del[p]["at"]) * 1000 >= self.PAIR_MS:
                    self._emit_delete(p, self._pending_del.pop(p))
            # Trim recent-hash cache
            cutoff = now - (self.RECENT_MS / 1000) * 4
            for p, (_, ts) in list(self._recent_hash.items()):
                if ts < cutoff:
                    self._recent_hash.pop(p, None)

    # ── accept a raw watchdog event ──────────────────────────────────────
    def _accept(self, raw):
        etype = raw["event_type"]
        path  = raw["src_path"]
        dest  = raw.get("dest_path")

        # Drop tool-private temp/swap/backup files at intake. Their churn is
        # an implementation detail of the editor/tool — never an event the
        # forensic analyst cares about. The *real* user file gets its own
        # MODIFIED/MOVED event from the same write sequence.
        if self._is_tool_tmp(path) and self._is_tool_tmp(dest or path):
            return

        if etype == "DELETED":
            baseline = self.db.get_baseline(path)
            self._pending_del[path] = {
                "at":          time.monotonic(),
                "old_hash":    baseline["hash"] if baseline else None,
                "baseline_had": baseline is not None,
            }
            return

        if etype == "MOVED":
            # Watchdog gave us a real rename — always an authoritative MOVED
            self._emit_final({
                "event_type": "MOVED",
                "src_path":   dest or path,
                "from_path":  path,
                "enqueued":   raw.get("enqueued"),
            })
            return

        # CREATED or MODIFIED — first try delete-pair correlation.
        # If a delete for another path recently happened and the new file's
        # hash matches, emit MOVED and cancel that delete.
        # If a delete for the SAME path was held (atomic-replace), it has
        # already been consumed and we surface this as MODIFIED.
        had_pending_delete = path in self._pending_del
        matched_from       = self._try_pair_with_delete(path)
        # Same-path replace upgrades the etype: a "CREATED" after a delete
        # on the same path is really a MODIFIED on a known file.
        if had_pending_delete and not matched_from and etype == "CREATED":
            etype = "MODIFIED"

        buf = self._pending.get(path)
        if buf is None:
            buf = {
                "type":  "MOVED" if matched_from else etype,
                "first": raw["enqueued"],
                "last":  raw["enqueued"],
                "dest":  None,
                "from_path": matched_from,
                "had_modify": etype == "MODIFIED",
            }
            self._pending[path] = buf
        else:
            # Upgrade type by priority; don't downgrade
            if self.PRIORITY[etype] > self.PRIORITY[buf["type"]]:
                buf["type"] = etype
            buf["last"] = raw["enqueued"]
            if etype == "MODIFIED":
                buf["had_modify"] = True
            if matched_from:
                buf["type"] = "MOVED"
                buf["from_path"] = matched_from

    def _try_pair_with_delete(self, new_path):
        """Resolve a recently-pending DELETE against a fresh CREATE/MODIFIED.

        Two cases:
          1. Classic rename — new file's hash equals the deleted file's
             baseline hash. Cancel the delete and return the old path so
             the event becomes MOVED.
          2. Atomic-replace on the same path — exiftool, vim's `:wq`, and
             MoveFileEx fire a DELETE on path P followed by a CREATE on
             the SAME path P with new content. The hashes differ, but
             treating this as DELETE+CREATE buries a real edit. We absorb
             the delete and return None so the event flushes as MODIFIED.
        """
        if not self._pending_del:
            return None
        try:
            new_hash = HashEngine.sha256(new_path)
        except Exception:
            new_hash = None

        # Same-path replace — collapse delete into MODIFIED on the same path
        if new_path in self._pending_del:
            self._pending_del.pop(new_path, None)
            return None

        # Cross-path move — match by hash
        if new_hash:
            for old_path, info in list(self._pending_del.items()):
                if info.get("old_hash") == new_hash:
                    self._pending_del.pop(old_path, None)
                    return old_path
        return None

    def _flush_path(self, path, now, force=False):
        buf = self._pending.pop(path, None)
        if not buf:
            return

        # Content-hash dedup — suppress a flurry of save events that all
        # produced the same end-state we just logged a moment ago.
        if buf["type"] in ("MODIFIED", "CREATED") and os.path.exists(path):
            try:
                h = HashEngine.sha256(path)
            except Exception:
                h = None
            if h:
                last = self._recent_hash.get(path)
                if last and last[0] == h and (now - last[1]) * 1000 < self.RECENT_MS:
                    return
                self._recent_hash[path] = (h, now)

        self._emit_final({
            "event_type": buf["type"],
            "src_path":   path,
            "from_path":  buf.get("from_path"),
            "enqueued":   buf["last"],
        })

    def _emit_delete(self, path, info):
        # Windows MoveFileEx(MOVEFILE_REPLACE_EXISTING) — used by exiftool,
        # text editors and many CLI tools — fires a DELETED on the dest
        # path even though the file ends up still present. If the path
        # exists at flush time, the "delete" is a false signal: drop it
        # silently rather than logging a phantom DELETE event.
        if os.path.exists(path):
            self._recent_hash.pop(path, None)
            return
        self._emit_final({
            "event_type": "DELETED",
            "src_path":   path,
            "enqueued":   time.monotonic(),
        })
        self._recent_hash.pop(path, None)

    def _emit_final(self, ev):
        try:
            self.work_q.put_nowait(ev)
        except Exception:
            pass


class _EventWorker(threading.Thread):
    """Background consumer — does the expensive forensic work off-thread."""

    # Shared across workers: last (path -> hash) we emitted an event for.
    # Final safety net against repeat modifies that slip past the coalescer.
    _last_emit = {}
    _last_emit_lock = threading.Lock()
    LAST_EMIT_WINDOW = 5.0   # seconds

    def __init__(self, db, work_q, alert_q, username, stop_evt):
        super().__init__(daemon=True, name="EventWorker")
        self.db       = db
        self.work_q   = work_q
        self.alert_q  = alert_q
        self.username = username
        self.stop_evt = stop_evt

    def run(self):
        while not self.stop_evt.is_set():
            try:
                raw = self.work_q.get(timeout=0.25)
            except queue.Empty:
                continue
            try:
                self._process(raw)
            except Exception as ex:
                self.alert_q.put({
                    "timestamp":  datetime.now().isoformat(),
                    "event_type": "ERROR",
                    "file_path":  raw.get("src_path", ""),
                    "severity":   "LOW",
                    "owner":      "SYSTEM",
                    "pid":        "N/A",
                    "process_name": f"AmniGuard error: {ex}",
                })

    @classmethod
    def _already_emitted(cls, path, new_hash):
        """True if we just emitted an event for this path with the same hash."""
        if not new_hash:
            return False
        now = time.monotonic()
        with cls._last_emit_lock:
            prev = cls._last_emit.get(path)
            if prev and prev[0] == new_hash and (now - prev[1]) < cls.LAST_EMIT_WINDOW:
                return True
            cls._last_emit[path] = (new_hash, now)
        return False

    def _process(self, raw):
        etype     = raw["event_type"]
        src_path  = raw["src_path"]
        from_path = raw.get("from_path")

        # Short-lived events (e.g. temp files) can disappear before we hash
        new_hash = HashEngine.sha256(src_path) if etype != "DELETED" else None

        baseline = self.db.get_baseline(src_path)
        old_hash = baseline["hash"] if baseline else None

        # For MOVED events, prefer the old location's baseline as "old state"
        if etype == "MOVED" and from_path:
            old_baseline = self.db.get_baseline(from_path)
            if old_baseline:
                baseline = old_baseline
                old_hash = old_baseline["hash"]

        # Hash unchanged → content-identical MODIFIED; still record metadata
        # changes (EXIF/ACL) but skip pure no-op FS hits
        content_identical = (
            etype == "MODIFIED" and new_hash and old_hash and new_hash == old_hash
        )

        # Final dedup safety net — skip if an identical event just fired
        if etype in ("MODIFIED", "CREATED") and self._already_emitted(src_path, new_hash):
            return

        meta = MetadataEngine.extract(src_path) if etype != "DELETED" else {}
        ts_check = meta.get("timestomp", {})

        # Forensic flag (timestomp evidence) — recorded regardless of how the
        # severity ladder treats it. AlertEngine.classify handles the severity
        # bump itself via the timestomp= argument.
        forensic_flag = ""
        if ts_check.get("suspected"):
            forensic_flag = f"⚠ TIMESTOMP DETECTED: {ts_check['indicator']}"
            meta["FORENSIC_FLAG"] = forensic_flag

        # ── FIX 3: accurate process attribution ───────────────────────────
        attribution = AttributionEngine.attribute(src_path)
        meta["attribution"] = attribution

        # ── FIX 2: line-level text diff ───────────────────────────────────
        diff_summary = deleted_lines = added_lines = unified = None
        new_snapshot = None
        if etype != "DELETED" and DiffEngine.is_text_file(src_path):
            new_snapshot = DiffEngine.read_text(src_path)
            if etype in ("MODIFIED", "MOVED") and baseline and baseline.get("content") is not None:
                diff_summary, deleted_lines, added_lines, unified = DiffEngine.diff(
                    baseline["content"], new_snapshot or "", src_path
                )

        # ── FIX 4: EXIF / metadata diff ───────────────────────────────────
        metadata_diff = None
        new_exif_json = None
        if etype != "DELETED":
            new_exif = ExifEngine.extract(src_path)
            new_exif_json = json.dumps(new_exif) if new_exif else None
            if etype in ("MODIFIED", "MOVED") and baseline and baseline.get("exif"):
                try:
                    old_exif = json.loads(baseline["exif"])
                except Exception:
                    old_exif = {}
                metadata_diff = ExifEngine.diff(old_exif, new_exif)
            meta["exif"] = new_exif

        # Suppress no-op MODIFIED events that have no diff signal at all
        if content_identical and not metadata_diff:
            return

        # Package forensic reasoning
        if metadata_diff:
            meta["metadata_diff"] = metadata_diff
        if unified:
            meta["unified_diff"]  = unified

        # Metadata-only flag — true when the only forensic signal is a metadata
        # field change (EXIF Artist, ACL, etc.) and there's no text-level
        # content change. Covers two cases:
        #   1) MODIFIED of a text file with identical hash (pure metadata write)
        #   2) MODIFIED/MOVED of a non-text file (image/PDF) with metadata_diff
        #      — exiftool's atomic-replace surfaces as MOVED on Windows, so we
        #      can't require etype==MODIFIED here.
        metadata_only = bool(
            etype in ("MODIFIED", "MOVED")
            and metadata_diff and not diff_summary
            and (content_identical or not DiffEngine.is_text_file(src_path))
        )

        # ── Smart severity classification (context-aware) ─────────────────
        # Counts are derived from the diff strings so the classifier can weigh
        # bulk-deletion incidents. Net-line reduction is what triggers the
        # ≥70 % CRITICAL band — replacement-only edits don't escalate.
        baseline_lines      = (len(baseline["content"].splitlines())
                               if baseline and baseline.get("content") else 0)
        new_lines_count     = (len(new_snapshot.splitlines())
                               if new_snapshot else 0)
        deleted_lines_count = (len(deleted_lines.splitlines())
                               if deleted_lines else 0)
        added_lines_count   = (len(added_lines.splitlines())
                               if added_lines else 0)
        baseline_existed    = baseline is not None

        sev, sev_reason = AlertEngine.classify(
            src_path, etype,
            baseline_existed=baseline_existed,
            baseline_lines=baseline_lines,
            new_lines=new_lines_count,
            deleted_lines_count=deleted_lines_count,
            added_lines_count=added_lines_count,
            metadata_only=metadata_only,
            timestomp=bool(ts_check.get("suspected")),
        )
        meta["severity_reason"] = sev_reason

        owner = meta.get("owner", "UNKNOWN")
        pid   = attribution.get("pid", "N/A")
        pname = attribution.get("process_name", "Unknown process")
        cmd   = attribution.get("command_line", "")

        file_name = os.path.basename(src_path) or src_path
        file_ext  = os.path.splitext(src_path)[1] or ""

        # Persist to DB
        event_id = self.db.log_event(
            etype, src_path, old_hash, new_hash,
            owner, pid, sev, json.dumps(meta), self.username,
            file_name=file_name, file_extension=file_ext,
            process_name=pname, command_line=cmd,
            diff_summary=diff_summary,
            deleted_lines=deleted_lines,
            added_lines=added_lines,
            metadata_diff=json.dumps(metadata_diff) if metadata_diff else None,
        )

        # Update / remove baseline
        if etype == "DELETED":
            self.db.delete_baseline(src_path)
        elif new_hash:
            self.db.save_baseline(
                src_path, new_hash,
                meta.get("size_bytes", 0),
                meta.get("permissions", ""),
                owner,
                content_snapshot=new_snapshot,
                exif_json=new_exif_json,
            )
            # MOVED → delete the old baseline row so it doesn't linger
            if etype == "MOVED" and from_path and from_path != src_path:
                self.db.delete_baseline(from_path)

        # Push to GUI (tiny payload — UI thread renders via root.after)
        latency_ms = int((time.monotonic() - raw.get("enqueued", time.monotonic())) * 1000)
        self.alert_q.put({
            "event_id":     event_id,
            "timestamp":    datetime.now().isoformat(),
            "event_type":   etype,
            "file_path":    src_path,
            "from_path":    from_path,
            "file_name":    file_name,
            "file_extension": file_ext,
            "severity":     sev,
            "severity_reason": sev_reason,
            "old_hash":     old_hash,
            "new_hash":     new_hash,
            "owner":        owner,
            "pid":          pid,
            "process_name": pname,
            "command_line": cmd,
            "attribution_reason":     attribution.get("reasons", []),
            "attribution_confidence": attribution.get("confidence", "unknown"),
            "attribution_summary":    attribution.get("summary", ""),
            "attribution_kind":       attribution.get("kind", "other"),
            "timestomp":    ts_check.get("suspected", False),
            "forensic_flag": forensic_flag,
            "diff_summary":  diff_summary,
            "deleted_lines": deleted_lines,
            "added_lines":   added_lines,
            "metadata_diff": metadata_diff,
            "metadata_diff_count": len(metadata_diff) if metadata_diff else 0,
            "metadata_only": metadata_only,
            "latency_ms":    latency_ms,
        })


class FileWatcher:
    WORKER_COUNT = 3

    def __init__(self, db, alert_q, username):
        self.db        = db
        self.alert_q   = alert_q
        self.username  = username
        self.raw_q     = queue.Queue()      # observer → coalescer
        self.work_q    = queue.Queue()      # coalescer → worker pool
        self.handler   = _EventHandler(self.raw_q)
        self.observers = []
        self.workers   = []
        self.coalescer = None
        self.stop_evt  = threading.Event()
        self.running   = False

    def start(self, paths):
        if not WATCHDOG_OK:
            return False
        AttributionEngine.start()
        self.stop_evt.clear()
        self.running = True
        # Coalescer (deduplicates / correlates)
        if self.coalescer is None or not self.coalescer.is_alive():
            self.coalescer = _Coalescer(self.raw_q, self.work_q, self.db, self.stop_evt)
            self.coalescer.start()
        # Worker pool (heavy work)
        if not self.workers:
            for _ in range(self.WORKER_COUNT):
                w = _EventWorker(self.db, self.work_q, self.alert_q,
                                 self.username, self.stop_evt)
                w.start()
                self.workers.append(w)
        for path in paths:
            if os.path.isdir(path):
                obs = Observer()
                obs.schedule(self.handler, path, recursive=True)
                obs.start()
                self.observers.append(obs)
        return True

    def add_path(self, path):
        if not WATCHDOG_OK or not self.running or not os.path.isdir(path):
            return
        obs = Observer()
        obs.schedule(self.handler, path, recursive=True)
        obs.start()
        self.observers.append(obs)

    def stop(self):
        self.running = False
        for obs in self.observers:
            obs.stop()
            obs.join()
        self.observers.clear()
        self.stop_evt.set()
        if self.coalescer:
            try:
                self.coalescer.drain()
            except Exception:
                pass
            self.coalescer.join(timeout=1.0)
            self.coalescer = None
        for w in self.workers:
            w.join(timeout=1.0)
        self.workers.clear()


# ══════════════════════════════════════════════════════════════════════════
#  GUI HELPERS
# ══════════════════════════════════════════════════════════════════════════
BG_DARK   = "#0d1117"
BG_PANEL  = "#161b22"
BG_CARD   = "#21262d"
FG_MAIN   = "#c9d1d9"
FG_DIM    = "#8b949e"
FG_DIMMER = "#6e7681"
BLUE      = "#58a6ff"
GREEN     = "#3fb950"
YELLOW    = "#d29922"
RED       = "#f85149"
PURPLE    = "#8957e5"
BORDER    = "#30363d"


def _btn(parent, text, cmd, bg=BG_CARD, fg=FG_MAIN, bold=False, pady=7, **kw):
    font = ("Segoe UI", 9, "bold") if bold else ("Segoe UI", 9)
    return tk.Button(parent, text=text, command=cmd, bg=bg, fg=fg,
                     font=font, relief=tk.FLAT, cursor="hand2",
                     activebackground=bg, activeforeground=fg, pady=pady, **kw)


def _lbl(parent, text, fg=FG_MAIN, size=9, bold=False, **kw):
    font = ("Segoe UI", size, "bold") if bold else ("Segoe UI", size)
    return tk.Label(parent, text=text, font=font, bg=BG_PANEL, fg=fg, **kw)


def _section_header(parent, text):
    tk.Label(parent, text=text, font=("Segoe UI", 9, "bold"),
             bg=BG_PANEL, fg=BLUE, anchor=tk.W).pack(padx=12, pady=(14, 3), fill=tk.X)
    tk.Frame(parent, bg=BORDER, height=1).pack(fill=tk.X, padx=12)


# ══════════════════════════════════════════════════════════════════════════
#  LOGIN WINDOW
# ══════════════════════════════════════════════════════════════════════════
class LoginWindow:
    def __init__(self, db):
        self.db   = db
        self.user = None

        self.root = tk.Tk()
        self.root.title("AmniGuard — Secure Login")
        self.root.resizable(False, False)
        self.root.configure(bg=BG_DARK)
        apply_window_icon(self.root)
        self._center(440, 640)
        self._logo_img = None        # keep PhotoImage ref alive (Tk GC)
        self._build()

    def _center(self, w, h):
        self.root.update_idletasks()
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        self.root.geometry(f"{w}x{h}+{(sw-w)//2}+{(sh-h)//2}")

    def _build(self):
        # ── Top accent strip — slim coloured bar gives the dark panel a
        #    professional "branded" edge without changing the theme.
        accent = tk.Frame(self.root, bg=BLUE, height=3)
        accent.pack(fill=tk.X, side=tk.TOP)

        # ── Logo block ──
        lf = tk.Frame(self.root, bg=BG_DARK)
        lf.pack(pady=(28, 6))

        # Try to load the real PNG logo; fall back to the emoji if the
        # asset is missing so the screen still renders cleanly.
        logo_loaded = False
        png = asset_path("amniguard_logo.png")
        if os.path.exists(png):
            try:
                src = tk.PhotoImage(file=png)
                # tk.PhotoImage.subsample only takes integer factors; the
                # source is 512x512 so subsample(4) → 128x128 fits the
                # login card comfortably.
                self._logo_img = src.subsample(4, 4)
                tk.Label(lf, image=self._logo_img,
                         bg=BG_DARK, bd=0).pack()
                logo_loaded = True
            except tk.TclError:
                logo_loaded = False
        if not logo_loaded:
            tk.Label(lf, text="🛡", font=("Segoe UI", 54),
                     bg=BG_DARK, fg=BLUE).pack()

        tk.Label(lf, text="AmniGuard", font=("Segoe UI", 22, "bold"),
                 bg=BG_DARK, fg=FG_MAIN).pack(pady=(8, 0))
        tk.Label(lf, text="Forensic-Aware File Integrity Monitor",
                 font=("Segoe UI", 9), bg=BG_DARK, fg=BLUE).pack(pady=(2, 0))
        tk.Label(lf, text="—  Secure Sign-In  —",
                 font=("Segoe UI", 8), bg=BG_DARK,
                 fg=FG_DIMMER).pack(pady=(8, 0))

        # ── Card ──
        card = tk.Frame(self.root, bg=BG_PANEL,
                        highlightbackground=BORDER, highlightthickness=1)
        card.pack(padx=40, pady=(14, 8), fill=tk.X)

        def _field(label, var, show=None, icon=""):
            row = tk.Frame(card, bg=BG_PANEL)
            row.pack(padx=20, pady=(14, 3), anchor=tk.W, fill=tk.X)
            tk.Label(row, text=f"{icon}  {label}".strip(),
                     font=("Segoe UI", 9, "bold"),
                     bg=BG_PANEL, fg=FG_MAIN, anchor=tk.W).pack(side=tk.LEFT)
            e = tk.Entry(card, textvariable=var, font=("Segoe UI", 11),
                         bg=BG_DARK, fg=FG_MAIN, relief=tk.FLAT,
                         insertbackground=FG_MAIN, bd=6,
                         highlightthickness=1,
                         highlightbackground=BORDER,
                         highlightcolor=BLUE,
                         **({"show": show} if show else {}))
            e.pack(padx=20, pady=(0, 4), fill=tk.X, ipady=6)
            return e

        self.uvar = tk.StringVar()
        self.pvar = tk.StringVar()
        u_entry = _field("Username", self.uvar, icon="👤")
        _field("Password", self.pvar, show="●", icon="🔑")

        self.err_lbl = tk.Label(card, text="", font=("Segoe UI", 8),
                                 bg=BG_PANEL, fg=RED)
        self.err_lbl.pack(padx=20, pady=(2, 0))

        _btn(card, "Sign In →", self._login,
             bg=BLUE, fg="white", bold=True, pady=12).pack(
                 padx=20, pady=(10, 22), fill=tk.X)

        # ── Footer block ──
        foot = tk.Frame(self.root, bg=BG_DARK)
        foot.pack(side=tk.BOTTOM, fill=tk.X, pady=(0, 14))
        tk.Label(foot, text="Default credentials:  admin  /  admin123",
                 font=("Segoe UI", 8), bg=BG_DARK, fg=FG_DIM).pack()
        tk.Label(foot,
                 text="© 2026  ·  Abdullahi Mohamed Abdi  ·  TP073532  ·  APU",
                 font=("Segoe UI", 7), bg=BG_DARK,
                 fg=FG_DIMMER).pack(pady=(4, 0))

        self.root.bind("<Return>", lambda _: self._login())
        u_entry.focus_set()

    def _login(self):
        u = self.uvar.get().strip()
        p = self.pvar.get()
        if not u or not p:
            self.err_lbl.config(text="⚠  Please enter both fields")
            return
        user = self.db.authenticate(u, p)
        if user:
            self.db.log_action(u, "LOGIN", f"Role: {user['role']}")
            self.user = user
            self.root.destroy()
        else:
            self.db.log_action(u, "FAILED_LOGIN", "")
            self.err_lbl.config(text="✗  Invalid username or password")
            self.pvar.set("")

    def run(self):
        self.root.mainloop()
        return self.user


# ══════════════════════════════════════════════════════════════════════════
#  MAIN APPLICATION
# ══════════════════════════════════════════════════════════════════════════
class AmniGuardApp:
    POLL_MS = 50          # FIX 1 — sub-100 ms UI latency
    STATS_PERIOD_MS = 1000   # coalesced stats refresh

    def __init__(self, db, user):
        self.db      = db
        self.user    = user
        self.alert_q = queue.Queue()
        self.watcher = FileWatcher(db, self.alert_q, user["username"])
        self.live    = False          # monitoring state
        self._alert_rows = []         # iids in dashboard tree

        self._stats_dirty = False

        self.root = tk.Tk()
        self.root.title(
            f"AmniGuard  ·  {user['username'].upper()}  ({user['role']})  ·  "
            f"Forensic File Integrity Monitor"
        )
        self.root.configure(bg=BG_DARK)
        apply_window_icon(self.root)
        self._center(1440, 900)
        self._styles()
        self._build()
        # Kick off the process sampler early so short-lived tools are caught
        AttributionEngine.start()
        self._poll()   # start queue polling

    def _center(self, w, h):
        self.root.update_idletasks()
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        self.root.geometry(f"{w}x{h}+{(sw-w)//2}+{(sh-h)//2}")

    def _styles(self):
        s = ttk.Style()
        s.theme_use("default")
        s.configure("TNotebook",     background=BG_DARK,  borderwidth=0)
        s.configure("TNotebook.Tab", background=BG_PANEL, foreground=FG_DIM,
                    padding=[18, 10], font=("Segoe UI", 9, "bold"), borderwidth=0)
        s.map("TNotebook.Tab",
              background=[("selected", BLUE)],
              foreground=[("selected", "white")])
        s.configure("Treeview", background=BG_DARK, foreground=FG_MAIN,
                    fieldbackground=BG_DARK, font=("Consolas", 8), rowheight=22)
        s.configure("Treeview.Heading", background=BG_PANEL, foreground=BLUE,
                    font=("Segoe UI", 8, "bold"), relief=tk.FLAT)
        s.map("Treeview", background=[("selected", BLUE)])

    # ── ROOT LAYOUT ──────────────────────────────────────────────────────
    def _build(self):
        self._header()

        body = tk.Frame(self.root, bg=BG_DARK)
        body.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 8))

        self._sidebar(body)

        nb_frame = tk.Frame(body, bg=BG_DARK)
        nb_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.nb = ttk.Notebook(nb_frame)
        self.nb.pack(fill=tk.BOTH, expand=True)

        self._tab_dashboard()
        self._tab_events()
        self._tab_timeline()
        self._tab_audit()
        self._tab_guide()
        self._tab_settings()

        # Status bar
        self.status = tk.Label(self.root, text="Ready — AmniGuard initialised",
                                font=("Segoe UI", 8), bg=BG_PANEL, fg=FG_DIM,
                                anchor=tk.W, padx=12)
        self.status.pack(fill=tk.X, side=tk.BOTTOM)

    # ── HEADER ────────────────────────────────────────────────────────────
    def _header(self):
        h = tk.Frame(self.root, bg=BG_PANEL, height=55)
        h.pack(fill=tk.X)
        h.pack_propagate(False)

        tk.Label(h, text="🔒 AmniGuard", font=("Segoe UI", 17, "bold"),
                 bg=BG_PANEL, fg=BLUE).pack(side=tk.LEFT, padx=18, pady=10)
        tk.Label(h, text="Forensic-Aware File Integrity Monitor",
                 font=("Segoe UI", 9), bg=BG_PANEL, fg=FG_DIMMER).pack(
                     side=tk.LEFT, padx=4)

        # Right: user badge + live indicator + logout
        rh = tk.Frame(h, bg=BG_PANEL)
        rh.pack(side=tk.RIGHT, padx=14)

        self.live_lbl = tk.Label(rh, text="● IDLE", font=("Segoe UI", 9, "bold"),
                                  bg=BG_PANEL, fg=YELLOW)
        self.live_lbl.pack(side=tk.LEFT, padx=10)

        tk.Label(rh, text=f"👤 {self.user['username']}  |  {self.user['role'].upper()}",
                 font=("Segoe UI", 8, "bold"), bg=BG_PANEL, fg=GREEN).pack(
                     side=tk.LEFT, padx=10)

        _btn(rh, "Logout", self._logout, bg="#3d0c0a", fg=RED,
             bold=True, pady=5).pack(side=tk.LEFT, padx=4)

    # ── SIDEBAR ───────────────────────────────────────────────────────────
    def _sidebar(self, parent):
        sb = tk.Frame(parent, bg=BG_PANEL, width=275)
        sb.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 8))
        sb.pack_propagate(False)

        # Watched paths
        _section_header(sb, "📁  Watched Paths")

        self.paths_lb = tk.Listbox(sb, bg=BG_DARK, fg=FG_MAIN,
                                    font=("Consolas", 8), selectbackground=BLUE,
                                    relief=tk.FLAT, height=5, bd=0,
                                    activestyle="none")
        self.paths_lb.pack(padx=12, pady=(4, 0), fill=tk.X)

        pbf = tk.Frame(sb, bg=BG_PANEL)
        pbf.pack(padx=12, pady=(4, 0), fill=tk.X)
        _btn(pbf, "+ Add Path", self._add_path, bg="#0f4a1e", fg=GREEN,
             bold=True, pady=5).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 3))
        _btn(pbf, "− Remove", self._remove_path, bg="#3d0c0a", fg=RED,
             bold=True, pady=5).pack(side=tk.LEFT, fill=tk.X, expand=True)

        # Monitoring control
        _section_header(sb, "⚡  Monitoring")

        self.mon_btn = _btn(sb, "▶  Start Real-Time Monitoring",
                            self._toggle_monitor, bg="#0f4a1e", fg=GREEN,
                            bold=True, pady=9)
        self.mon_btn.pack(padx=12, pady=(6, 3), fill=tk.X)

        _btn(sb, "⊡  Create / Refresh Baseline",
             self._do_baseline, bg="#0d2a4a", fg=BLUE,
             bold=True, pady=7).pack(padx=12, pady=3, fill=tk.X)

        # Statistics
        _section_header(sb, "📊  Live Statistics")

        self._svars = {}
        for key, label, color in [
            ("files",    "📦 Baselined Files", FG_MAIN),
            ("events",   "📝 Total Events",    FG_MAIN),
            ("critical", "🔴 CRITICAL",        RED),
            ("high",     "🟠 HIGH",            YELLOW),
            ("medium",   "🔵 MEDIUM",          BLUE),
            ("low",      "🟢 LOW",             GREEN),
        ]:
            row = tk.Frame(sb, bg=BG_PANEL)
            row.pack(padx=14, pady=1, fill=tk.X)
            tk.Label(row, text=label, font=("Segoe UI", 8),
                     bg=BG_PANEL, fg=color, anchor=tk.W).pack(side=tk.LEFT)
            v = tk.StringVar(value="0")
            tk.Label(row, textvariable=v, font=("Segoe UI", 8, "bold"),
                     bg=BG_PANEL, fg=color, anchor=tk.E).pack(side=tk.RIGHT)
            self._svars[key] = v

        # Chain integrity
        _section_header(sb, "🔗  Chain Integrity")

        self.chain_lbl = tk.Label(sb, text="⏳ Not yet verified",
                                   font=("Segoe UI", 8, "bold"),
                                   bg=BG_PANEL, fg=YELLOW, anchor=tk.W)
        self.chain_lbl.pack(padx=14, pady=(4, 0), fill=tk.X)

        _btn(sb, "🔗 Verify Audit Chain", self._verify_chain,
             bg="#1a0d3d", fg=PURPLE, bold=True, pady=6).pack(
                 padx=12, pady=6, fill=tk.X)

        # Export
        _section_header(sb, "📤  Export")
        _btn(sb, "📄 Export Audit Log (JSON)",
             self._export_json, bg=BG_CARD, fg=FG_MAIN, pady=6).pack(
                 padx=12, pady=4, fill=tk.X)
        _btn(sb, "📝 Generate Forensic Report  (.txt / .pdf / .json)",
             self._generate_report, bg="#0d2a4a", fg=BLUE, bold=True, pady=7).pack(
                 padx=12, pady=4, fill=tk.X)

        self._refresh_paths_lb()

    # ── TAB 1: DASHBOARD ─────────────────────────────────────────────────
    def _tab_dashboard(self):
        frame = tk.Frame(self.nb, bg=BG_DARK)
        self.nb.add(frame, text="🚨 Dashboard")

        # KPI stat-card strip
        kpi_bar = tk.Frame(frame, bg=BG_DARK)
        kpi_bar.pack(fill=tk.X, padx=8, pady=(8, 4))

        self._kpi_vars = {}
        for key, label, fg, bg in [
            ("files",    "BASELINED",  BLUE,   "#0d2a4a"),
            ("events",   "EVENTS",     FG_MAIN,"#1a2332"),
            ("critical", "CRITICAL",   "white", "#3d0c0a"),
            ("high",     "HIGH",       "white", "#4a3312"),
            ("medium",   "MEDIUM",     "white", "#0d2a4a"),
            ("low",      "LOW",        "white", "#0f3a1e"),
        ]:
            card = tk.Frame(kpi_bar, bg=bg, bd=0,
                             highlightthickness=1, highlightbackground=BORDER)
            card.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=3)

            var = tk.StringVar(value="0")
            self._kpi_vars[key] = var
            tk.Label(card, textvariable=var,
                     font=("Segoe UI", 22, "bold"),
                     bg=bg, fg=fg, pady=2).pack(pady=(10, 0))
            tk.Label(card, text=label,
                     font=("Segoe UI", 8, "bold"),
                     bg=bg, fg=fg).pack(pady=(0, 10))

        # Sub-header
        sh = tk.Frame(frame, bg=BG_PANEL, height=42)
        sh.pack(fill=tk.X, padx=8)
        sh.pack_propagate(False)
        tk.Label(sh, text="Live Alert Feed — real-time file-integrity events",
                 font=("Segoe UI", 10, "bold"), bg=BG_PANEL, fg=BLUE).pack(
                     side=tk.LEFT, padx=15, pady=10)
        self.alert_count = tk.Label(sh, text="0 alerts", font=("Segoe UI", 8),
                                     bg=BG_PANEL, fg=FG_DIM)
        self.alert_count.pack(side=tk.RIGHT, padx=15)

        # Treeview (FIX 2/3/4 — now surfaces Ext + Process + Diff flag)
        cols = ("Time", "Severity", "Event", "File", "Ext",
                "Process [PID]", "Owner", "Timestomp ⚠", "Δ")
        self.dash_tree = ttk.Treeview(frame, columns=cols, show="headings")
        for col, w in zip(cols, [140, 96, 110, 300, 55, 250, 140, 82, 35]):
            self.dash_tree.heading(col, text=col)
            self.dash_tree.column(col, width=w, minwidth=40)

        for sev, color in AlertEngine.COLORS.items():
            self.dash_tree.tag_configure(sev, foreground=color,
                                          font=("Consolas", 8, "bold") if sev in ("CRITICAL","HIGH") else ("Consolas", 8))

        vsb = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=self.dash_tree.yview)
        hsb = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=self.dash_tree.xview)
        self.dash_tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.dash_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(5,0), pady=4)
        vsb.pack(side=tk.RIGHT, fill=tk.Y, pady=4)
        self.dash_tree.bind("<Double-1>", self._detail_popup)

    # ── TAB 2: FULL EVENT LOG ─────────────────────────────────────────────
    def _tab_events(self):
        frame = tk.Frame(self.nb, bg=BG_DARK)
        self.nb.add(frame, text="📋 Event Log")

        # Filter bar
        fb = tk.Frame(frame, bg=BG_PANEL, height=44)
        fb.pack(fill=tk.X)
        fb.pack_propagate(False)
        tk.Label(fb, text="🔍 Filter:", font=("Segoe UI", 9),
                 bg=BG_PANEL, fg=FG_DIM).pack(side=tk.LEFT, padx=14, pady=10)

        self.filter_var = tk.StringVar()
        self.filter_var.trace_add("write", lambda *_: self._refresh_events())
        tk.Entry(fb, textvariable=self.filter_var,
                 font=("Segoe UI", 10), bg=BG_DARK, fg=FG_MAIN,
                 relief=tk.FLAT, insertbackground=FG_MAIN, bd=5, width=38
                 ).pack(side=tk.LEFT, pady=9, ipady=3)

        _btn(fb, "↻ Refresh", self._refresh_events, bg=BG_CARD, fg=FG_MAIN,
             pady=4).pack(side=tk.LEFT, padx=10)

        # Treeview
        cols = ("ID", "Timestamp", "Type", "Severity", "File Name", "Ext",
                "Path", "Process", "PID", "Owner", "Δ")
        self.ev_tree = ttk.Treeview(frame, columns=cols, show="headings")
        for col, w in zip(cols, [40, 150, 78, 78, 190, 55, 360, 180, 70, 130, 35]):
            self.ev_tree.heading(col, text=col)
            self.ev_tree.column(col, width=w, minwidth=40)

        for sev, color in AlertEngine.COLORS.items():
            self.ev_tree.tag_configure(sev, foreground=color)

        vsb = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=self.ev_tree.yview)
        hsb = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=self.ev_tree.xview)
        self.ev_tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.ev_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(5,0), pady=4)
        vsb.pack(side=tk.RIGHT, fill=tk.Y, pady=4)
        self.ev_tree.bind("<Double-1>", self._detail_popup)

    # ── TAB 3: ACTIVITY TIMELINE ──────────────────────────────────────────
    def _tab_timeline(self):
        frame = tk.Frame(self.nb, bg=BG_PANEL)
        self.nb.add(frame, text="📈 Timeline")

        sh = tk.Frame(frame, bg=BG_PANEL, height=44)
        sh.pack(fill=tk.X)
        sh.pack_propagate(False)
        tk.Label(sh, text="File Event Activity Timeline",
                 font=("Segoe UI", 10, "bold"), bg=BG_PANEL, fg=BLUE).pack(
                     side=tk.LEFT, padx=15, pady=10)
        _btn(sh, "↻ Refresh Chart", self._refresh_chart, bg=BG_CARD,
             fg=FG_MAIN, pady=4).pack(side=tk.RIGHT, padx=15, pady=10)

        self.chart_area = tk.Frame(frame, bg=BG_PANEL)
        self.chart_area.pack(fill=tk.BOTH, expand=True)

    # ── TAB 4: AUDIT CHAIN ───────────────────────────────────────────────
    def _tab_audit(self):
        frame = tk.Frame(self.nb, bg=BG_DARK)
        self.nb.add(frame, text="🔗 Audit Chain")

        sh = tk.Frame(frame, bg=BG_PANEL, height=44)
        sh.pack(fill=tk.X)
        sh.pack_propagate(False)
        tk.Label(sh, text="Tamper-Evident HMAC Audit Chain — User & System Actions",
                 font=("Segoe UI", 10, "bold"), bg=BG_PANEL, fg=BLUE).pack(
                     side=tk.LEFT, padx=15, pady=10)
        _btn(sh, "↻ Refresh", self._refresh_audit, bg=BG_CARD,
             fg=FG_MAIN, pady=4).pack(side=tk.RIGHT, padx=15)

        cols = ("Timestamp", "User", "Action", "Detail")
        self.audit_tree = ttk.Treeview(frame, columns=cols, show="headings")
        for col, w in zip(cols, [175, 120, 160, 600]):
            self.audit_tree.heading(col, text=col)
            self.audit_tree.column(col, width=w)

        vsb = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=self.audit_tree.yview)
        self.audit_tree.configure(yscrollcommand=vsb.set)
        self.audit_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(5,0), pady=4)
        vsb.pack(side=tk.RIGHT, fill=tk.Y, pady=4)

    # ── TAB 5: USAGE GUIDE ───────────────────────────────────────────────
    def _tab_guide(self):
        frame = tk.Frame(self.nb, bg=BG_DARK)
        self.nb.add(frame, text="📘 Guide")

        sh = tk.Frame(frame, bg=BG_PANEL, height=44)
        sh.pack(fill=tk.X)
        sh.pack_propagate(False)
        tk.Label(sh, text="AmniGuard — User Guide & Workflow Reference",
                 font=("Segoe UI", 10, "bold"), bg=BG_PANEL, fg=BLUE).pack(
                     side=tk.LEFT, padx=15, pady=10)

        body = tk.Frame(frame, bg=BG_DARK)
        body.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        txt = tk.Text(body, bg=BG_DARK, fg=FG_MAIN,
                      font=("Segoe UI", 10), relief=tk.FLAT,
                      wrap=tk.WORD, padx=22, pady=18,
                      insertbackground=FG_MAIN, spacing1=2, spacing3=3)
        vsb = ttk.Scrollbar(body, orient=tk.VERTICAL, command=txt.yview)
        txt.configure(yscrollcommand=vsb.set)
        txt.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)

        # Text tags for simple formatting
        txt.tag_configure("h1",    font=("Segoe UI", 16, "bold"), foreground=BLUE,
                          spacing1=8, spacing3=6)
        txt.tag_configure("h2",    font=("Segoe UI", 12, "bold"), foreground=BLUE,
                          spacing1=14, spacing3=4)
        txt.tag_configure("step",  font=("Segoe UI", 10, "bold"), foreground=GREEN)
        txt.tag_configure("warn",  font=("Segoe UI", 10, "bold"), foreground=RED)
        txt.tag_configure("tip",   font=("Segoe UI", 10, "italic"), foreground=YELLOW)
        txt.tag_configure("code",  font=("Consolas", 9), foreground=PURPLE,
                          background=BG_PANEL)
        txt.tag_configure("dim",   font=("Segoe UI", 9), foreground=FG_DIM)
        txt.tag_configure("bullet",font=("Segoe UI", 10), foreground=FG_MAIN,
                          lmargin1=20, lmargin2=40)

        def add(text, *tags):
            txt.insert(tk.END, text, tags if tags else None)

        add("🔒  Welcome to AmniGuard\n", "h1")
        add("A forensic-aware File-Integrity Monitoring system. AmniGuard watches\n"
            "folders you nominate, detects every create / modify / delete / rename\n"
            "event in real time, attributes each change to the actual process that\n"
            "caused it, and writes every fact to a tamper-evident HMAC-chained\n"
            "audit ledger. Use it for evidence-grade change monitoring.\n", "dim")

        add("\n① Getting started\n", "h2")
        add("  1.  Add one or more folders to watch\n", "step")
        add("      Sidebar → ", "bullet"); add("+ Add Path", "code")
        add("  and pick a directory.\n"
            "      Recursive: all sub-folders are covered automatically.\n\n", "bullet")

        add("  2.  Create a baseline\n", "step")
        add("      Sidebar → ", "bullet"); add("⊡ Create / Refresh Baseline", "code")
        add(".\n      AmniGuard hashes every file, extracts metadata/EXIF, and\n"
            "      snapshots text content so future changes can be diffed\n"
            "      line-by-line.\n\n", "bullet")

        add("  3.  Start real-time monitoring\n", "step")
        add("      Sidebar → ", "bullet"); add("▶ Start Real-Time Monitoring", "code")
        add(".\n      The header pill turns ", "bullet")
        add("● LIVE", "step"); add(" (green).\n\n", "bullet")

        add("\n② Reading the dashboard\n", "h2")
        add("  • KPI strip  — totals, baselined files, live severity counters.\n"
            "  • Live alert feed — newest events on top, colour-coded by severity.\n"
            "  • Double-click any row to open a detailed popup with:\n"
            "      process name + PID + command line, SHA-256 before/after,\n"
            "      line-level diff (for code/text files), metadata/EXIF diff,\n"
            "      attribution reasoning, and timestomp indicator.\n", "bullet")

        add("\n③ Severity legend\n", "h2")
        add("  🔴  CRITICAL   Delete / rename of a baselined file, or obvious tamper.\n", "bullet")
        add("  🟠  HIGH       Content or metadata modification of a baselined file.\n", "bullet")
        add("  🔵  MEDIUM     Routine creation within a watched folder.\n", "bullet")
        add("  🟢  LOW        Benign touches (timestamp only, same hash).\n", "bullet")

        add("\n④ Event types\n", "h2")
        add("  CREATED    A new file appeared in a watched path.\n", "bullet")
        add("  MODIFIED   Content SHA-256 changed from baseline.\n", "bullet")
        add("  DELETED    Baselined file is gone.\n", "bullet")
        add("  MOVED      A DELETE + CREATE pair with matching hash is\n"
            "             collapsed into one MOVED/RENAMED event (not two).\n", "bullet")

        add("\n⑤ What makes AmniGuard forensic-grade\n", "h2")
        add("  • Process attribution — cross-references open handles, command lines,\n"
            "    and filename/extension scoring to name the actual offending process\n"
            "    (not just the last one that touched the file system).\n", "bullet")
        add("  • Line-level diff for text formats: .py .txt .log .md .json .ini\n"
            "    .yaml .csv .html .js .ts .java .c .cpp and more.\n", "bullet")
        add("  • Metadata/EXIF diff — catches changes like Artist/Author/Copyright\n"
            "    edits from ", "bullet"); add("exiftool", "code")
        add(", Word, Photoshop, etc.\n", "bullet")
        add("  • Timestomp detection — flags impossible/rewritten mtimes.\n", "bullet")
        add("  • HMAC-chained ledger — each row seals the one before it; any tamper\n"
            "    breaks the chain and is surfaced on the Audit Chain tab.\n", "bullet")

        add("\n⑥ Generating reports\n", "h2")
        add("  Sidebar → ", "bullet"); add("📝 Generate Forensic Report", "code")
        add(".\n  Three formats:\n", "bullet")
        add("     .txt   Raw indented plain-text — best for quick triage.\n", "bullet")
        add("     .pdf   Professional, paginated, colour-coded — case-ready.\n", "bullet")
        add("     .json  Full structured machine-readable record.\n", "bullet")
        add("  All formats preserve the chain-integrity verdict so downstream\n"
            "  tooling can confirm the ledger wasn't tampered with.\n", "bullet")

        add("\n⑦ Exporting raw evidence\n", "h2")
        add("  Sidebar → ", "bullet"); add("📄 Export Audit Log (JSON)", "code")
        add(" dumps every event.\n", "bullet")
        add("  Sidebar → ", "bullet"); add("🔗 Verify Audit Chain", "code")
        add(" walks the HMAC chain and reports\n"
            "  the first broken row (if any).\n", "bullet")

        add("\n⑧ Best-practice workflow\n", "h2")
        add("  1.  Add only the folders you care about — keep noise low.\n", "bullet")
        add("  2.  Baseline when the system is in a known-good state.\n", "bullet")
        add("  3.  Start monitoring; leave AmniGuard running for the session.\n", "bullet")
        add("  4.  After each incident, generate a PDF report + JSON export.\n", "bullet")
        add("  5.  Verify the audit chain before closing the case.\n", "bullet")

        add("\n⑨ Troubleshooting\n", "h2")
        add("  • “watchdog missing” → ", "bullet"); add("pip install watchdog", "code"); add("\n", "bullet")
        add("  • No process attribution → ", "bullet"); add("pip install psutil", "code"); add("\n", "bullet")
        add("  • Missing EXIF diffs → ", "bullet"); add("pip install pillow", "code")
        add("  and/or install exiftool.\n", "bullet")
        add("  • No PDF option → ", "bullet"); add("pip install reportlab", "code"); add("\n", "bullet")

        add("\n⚠  Scope & safety\n", "h2")
        add("  AmniGuard is a read-only observer. It will never modify watched\n"
            "  files. All changes it records are written to a local SQLite\n"
            "  ledger inside its install directory.\n", "warn")
        add("\n", "dim")

        txt.configure(state=tk.DISABLED)   # read-only

    # ── TAB 6: SETTINGS ───────────────────────────────────────────────────
    def _tab_settings(self):
        frame = tk.Frame(self.nb, bg=BG_DARK)
        self.nb.add(frame, text="⚙ Settings")

        inner = tk.Frame(frame, bg=BG_DARK)
        inner.pack(padx=30, pady=20, fill=tk.BOTH)

        # User management (admin only)
        if self.user["role"] == "admin":
            uf = tk.LabelFrame(inner, text="  👥  User Management  ",
                               font=("Segoe UI", 9, "bold"),
                               bg=BG_DARK, fg=BLUE, bd=2, relief=tk.GROOVE)
            uf.pack(fill=tk.X, pady=(0, 16))

            row = tk.Frame(uf, bg=BG_DARK)
            row.pack(padx=16, pady=12, fill=tk.X)

            for label, attr, show in [("New Username", "nu_var", None),
                                       ("Password",    "np_var", "●")]:
                tk.Label(row, text=label + ":", font=("Segoe UI", 9),
                         bg=BG_DARK, fg=FG_MAIN).pack(side=tk.LEFT)
                v = tk.StringVar()
                setattr(self, attr, v)
                kw = {"show": show} if show else {}
                tk.Entry(row, textvariable=v, font=("Segoe UI", 9),
                         bg=BG_PANEL, fg=FG_MAIN, relief=tk.FLAT,
                         insertbackground=FG_MAIN, bd=4, width=18,
                         **kw).pack(side=tk.LEFT, padx=(4, 14), ipady=3)

            tk.Label(row, text="Role:", font=("Segoe UI", 9),
                     bg=BG_DARK, fg=FG_MAIN).pack(side=tk.LEFT)
            self.role_var = tk.StringVar(value="analyst")
            tk.OptionMenu(row, self.role_var, "analyst", "admin").pack(side=tk.LEFT, padx=6)

            _btn(row, "Create User", self._create_user,
                 bg="#0f4a1e", fg=GREEN, bold=True, pady=5).pack(side=tk.LEFT, padx=8)

        # System info
        sf = tk.LabelFrame(inner, text="  ℹ️  System Information  ",
                           font=("Segoe UI", 9, "bold"),
                           bg=BG_DARK, fg=BLUE, bd=2, relief=tk.GROOVE)
        sf.pack(fill=tk.X)

        info = [
            ("Platform",          PLATFORM),
            ("Python",            sys.version.split()[0]),
            ("watchdog",          "✓ Available" if WATCHDOG_OK else "✗ pip install watchdog"),
            ("psutil",            "✓ Available" if PSUTIL_OK   else "✗ pip install psutil"),
            ("Pillow (EXIF)",     "✓ Available" if PIL_OK      else "— pip install pillow"),
            ("exiftool",          EXIFTOOL_PATH or "— not on PATH (optional)"),
            ("win32security",     "✓ Available" if WIN32_OK else ("— not loaded" if PLATFORM == "Windows" else "(not needed)")),
            ("Database",          Database.DB_FILE),
            ("Logged in as",      f"{self.user['username']} ({self.user['role']})"),
        ]
        for k, v in info:
            row = tk.Frame(sf, bg=BG_DARK)
            row.pack(padx=16, pady=2, fill=tk.X)
            tk.Label(row, text=f"{k}:", font=("Segoe UI", 8, "bold"),
                     bg=BG_DARK, fg=FG_DIM, width=22, anchor=tk.W).pack(side=tk.LEFT)
            tk.Label(row, text=v, font=("Consolas", 8),
                     bg=BG_DARK, fg=FG_MAIN, anchor=tk.W).pack(side=tk.LEFT)

    # ── SIDEBAR ACTIONS ───────────────────────────────────────────────────
    def _add_path(self):
        path = filedialog.askdirectory(title="Select Directory to Watch")
        if not path:
            return
        if self.db.add_path(path, self.user["username"]):
            self.db.log_action(self.user["username"], "ADD_WATCH_PATH", path)
            self._refresh_paths_lb()
            self._status(f"Added watch path: {path}")
            if self.live:
                self.watcher.add_path(path)
        else:
            messagebox.showinfo("Already Watched", "That path is already in the watchlist.")

    def _remove_path(self):
        sel = self.paths_lb.curselection()
        if not sel:
            return
        path = self.paths_lb.get(sel[0])
        if messagebox.askyesno("Remove Path", f"Remove:\n{path}"):
            self.db.remove_path(path)
            self.db.log_action(self.user["username"], "REMOVE_WATCH_PATH", path)
            self._refresh_paths_lb()

    def _refresh_paths_lb(self):
        self.paths_lb.delete(0, tk.END)
        for p in self.db.get_paths():
            self.paths_lb.insert(tk.END, p)

    def _toggle_monitor(self):
        if not self.live:
            paths = self.db.get_paths()
            if not paths:
                messagebox.showwarning("No Paths", "Add at least one watch path first.")
                return
            if not WATCHDOG_OK:
                messagebox.showerror("watchdog Missing",
                    "The watchdog library is not installed.\n"
                    "Run:  pip install watchdog")
                return
            self.watcher.start(paths)
            self.live = True
            self.mon_btn.config(text="⏹  Stop Monitoring", bg="#3d0c0a", fg=RED)
            self.live_lbl.config(text="● LIVE", fg=GREEN)
            self.db.log_action(self.user["username"], "START_MONITORING",
                               f"Paths: {', '.join(paths)}")
            self._status("Real-time monitoring ACTIVE — watchdog observer running")
        else:
            self.watcher.stop()
            self.live = False
            self.mon_btn.config(text="▶  Start Real-Time Monitoring",
                                bg="#0f4a1e", fg=GREEN)
            self.live_lbl.config(text="● IDLE", fg=YELLOW)
            self.db.log_action(self.user["username"], "STOP_MONITORING", "")
            self._status("Monitoring stopped")

    def _do_baseline(self):
        paths = self.db.get_paths()
        if not paths:
            messagebox.showwarning("No Paths", "Add at least one watch path first.")
            return

        def _run():
            count = 0
            for path in paths:
                for root, _, files in os.walk(path):
                    for fname in files:
                        fp = os.path.join(root, fname)
                        h  = HashEngine.sha256(fp)
                        if not h:
                            continue
                        m = MetadataEngine.extract(fp)
                        snap = None
                        if DiffEngine.is_text_file(fp):
                            snap = DiffEngine.read_text(fp)
                        exif = ExifEngine.extract(fp)
                        self.db.save_baseline(
                            fp, h, m.get("size_bytes", 0),
                            m.get("permissions", ""), m.get("owner", ""),
                            content_snapshot=snap,
                            exif_json=json.dumps(exif) if exif else None,
                        )
                        count += 1
            self.root.after(0, lambda: self._baseline_done(count))

        self._status("Baselining — scanning all watched paths…")
        self.db.log_action(self.user["username"], "CREATE_BASELINE",
                           f"Paths: {', '.join(paths)}")
        threading.Thread(target=_run, daemon=True).start()

    def _baseline_done(self, count):
        self._refresh_stats()
        self._status(f"Baseline complete — {count} files indexed")
        messagebox.showinfo("Baseline Complete",
                            f"✓  {count} files successfully baselined.")

    def _verify_chain(self):
        valid, broken_at = self.db.verify_chain()
        if valid:
            self.chain_lbl.config(text="✓ Chain intact", fg=GREEN)
            messagebox.showinfo("Chain Verification",
                "✅  Audit chain is INTACT\n\n"
                "All HMAC links verified — no tampering detected.")
        else:
            self.chain_lbl.config(text=f"✗ BROKEN at event #{broken_at}", fg=RED)
            messagebox.showerror("CHAIN BROKEN — TAMPERING DETECTED",
                f"⚠️  Audit log integrity COMPROMISED\n\n"
                f"Chain hash mismatch at event ID: {broken_at}\n\n"
                "The log database has been modified after events were written.\n"
                "This is a critical forensic indicator — treat as evidence.")
        self.db.log_action(self.user["username"], "VERIFY_CHAIN",
                           f"{'VALID' if valid else f'BROKEN at #{broken_at}'}")

    def _export_json(self):
        fp = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("All", "*.*")],
            initialfile=f"amniguard_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        if not fp:
            return
        events = self.db.get_events(limit=99999)
        payload = {
            "export_timestamp": datetime.now().isoformat(),
            "exported_by":      self.user["username"],
            "total_events":     len(events),
            "events": [
                {"id": e[0], "timestamp": e[1], "type": e[2], "file": e[3],
                 "severity": e[8], "owner": e[6], "pid": e[7]}
                for e in events
            ]
        }
        with open(fp, "w") as f:
            json.dump(payload, f, indent=2)
        self.db.log_action(self.user["username"], "EXPORT_JSON", fp)
        self._status(f"Exported {len(events)} events → {fp}")

    # ── Report generation ────────────────────────────────────────────────
    def _generate_report(self):
        """Open a small dialog so the user picks RAW (.txt), PRO (.pdf) or JSON."""
        pop = tk.Toplevel(self.root)
        pop.title("Generate Forensic Report")
        pop.configure(bg=BG_DARK)
        pop.resizable(False, False)
        pop.geometry("460x340")
        pop.transient(self.root); pop.grab_set()

        tk.Label(pop, text="📝  Generate Forensic Report",
                 font=("Segoe UI", 13, "bold"),
                 bg=BG_DARK, fg=BLUE).pack(pady=(18, 4))
        tk.Label(pop,
                 text="Pick a format. Reports are filtered to highlight\n"
                      "key incidents — noise is suppressed.",
                 font=("Segoe UI", 9), bg=BG_DARK, fg=FG_DIM,
                 justify=tk.CENTER).pack(pady=(0, 14))

        def _go(fmt):
            pop.destroy()
            self._run_report(fmt)

        _btn(pop, "📝  Plain-Text Report (.txt)  — raw + indented",
             lambda: _go("txt"), bg=BG_CARD, fg=FG_MAIN, bold=True, pady=9
             ).pack(padx=24, pady=5, fill=tk.X)

        pdf_label = ("📕  Professional PDF Report (.pdf)"
                     if REPORTLAB_OK
                     else "📕  PDF Report  (requires: pip install reportlab)")
        _btn(pop, pdf_label,
             (lambda: _go("pdf")) if REPORTLAB_OK else (lambda: None),
             bg=BG_CARD, fg=BLUE if REPORTLAB_OK else FG_DIMMER,
             bold=True, pady=9).pack(padx=24, pady=5, fill=tk.X)

        _btn(pop, "🗂  Raw JSON Export (.json)",
             lambda: _go("json"), bg=BG_CARD, fg=FG_MAIN, pady=7
             ).pack(padx=24, pady=5, fill=tk.X)

        _btn(pop, "Cancel", pop.destroy, bg="#3d0c0a", fg=RED,
             pady=6).pack(padx=24, pady=(10, 10), fill=tk.X)

    def _run_report(self, fmt):
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        if fmt == "txt":
            ftypes = [("Text Report", "*.txt")]; ext = ".txt"
            initial = f"amniguard_report_{ts}.txt"
        elif fmt == "pdf":
            ftypes = [("PDF Report", "*.pdf")];  ext = ".pdf"
            initial = f"amniguard_report_{ts}.pdf"
        else:
            ftypes = [("JSON", "*.json")];       ext = ".json"
            initial = f"amniguard_export_{ts}.json"

        fp = filedialog.asksaveasfilename(
            defaultextension=ext, filetypes=ftypes, initialfile=initial)
        if not fp:
            return

        self._status("Generating forensic report…")

        def _build():
            try:
                if fmt == "txt":
                    with open(fp, "w", encoding="utf-8") as f:
                        f.write(self._build_report_text())
                elif fmt == "pdf":
                    self._build_report_pdf(fp)
                else:
                    with open(fp, "w", encoding="utf-8") as f:
                        json.dump(self._build_report_json(), f, indent=2, default=str)
                self.db.log_action(self.user["username"],
                                   f"GENERATE_REPORT_{fmt.upper()}", fp)
                self.root.after(0, lambda: (
                    self._status(f"Report saved → {fp}"),
                    messagebox.showinfo("Report Generated",
                        f"✓  Forensic report saved:\n\n{fp}")
                ))
            except Exception as ex:
                err = str(ex)
                self.root.after(0, lambda: messagebox.showerror(
                    "Report Error", f"Failed to generate report:\n{err}"))

        threading.Thread(target=_build, daemon=True).start()

    # ── Shared report data model ─────────────────────────────────────────
    def _gather_report_data(self):
        rows = self.db.conn.execute("""
            SELECT id,timestamp,event_type,file_path,file_name,file_extension,
                   old_hash,new_hash,file_owner,pid,process_name,command_line,
                   severity,diff_summary,deleted_lines,added_lines,
                   metadata_diff,metadata_json
            FROM audit_events ORDER BY id ASC
        """).fetchall()

        sev_counts  = defaultdict(int)
        type_counts = defaultdict(int)
        key_events  = []             # CRITICAL/HIGH or with metadata/text diff
        noise_count = 0

        for row in rows:
            sev_counts[row[12]] += 1
            type_counts[row[2]] += 1
            is_key = (
                row[12] in ("CRITICAL", "HIGH")
                or row[13]           # diff_summary
                or row[16]           # metadata_diff
            )
            if is_key:
                key_events.append(row)
            else:
                noise_count += 1

        top_files = defaultdict(int)
        for row in rows:
            top_files[row[3] or "?"] += 1

        chain_valid, broken = self.db.verify_chain()
        return {
            "rows":         rows,
            "sev_counts":   dict(sev_counts),
            "type_counts":  dict(type_counts),
            "key_events":   key_events,
            "noise_count":  noise_count,
            "top_files":    top_files,
            "chain_valid":  chain_valid,
            "chain_broken": broken,
        }

    def _build_report_text(self):
        W = 78
        HR  = "═" * W
        hr2 = "─" * W

        now = datetime.now()
        sev_counts = self.db.count_by_severity()
        all_events = self.db.conn.execute("""
            SELECT id,timestamp,event_type,file_path,file_name,file_extension,
                   old_hash,new_hash,file_owner,pid,process_name,command_line,
                   severity,diff_summary,deleted_lines,added_lines,
                   metadata_diff,metadata_json
            FROM audit_events ORDER BY id ASC
        """).fetchall()

        total = len(all_events)
        verdict_counts = {"MALICIOUS": 0, "SUSPICIOUS": 0, "BENIGN": 0}
        type_counts    = defaultdict(int)
        for row in all_events:
            type_counts[row[2]] += 1
            try:
                m = json.loads(row[17] or "{}")
                v = (m.get("forensic", {}) or {}).get("verdict")
                if v in verdict_counts:
                    verdict_counts[v] += 1
            except Exception:
                pass

        buf = []
        A = buf.append

        # ── Header ──
        A(HR); A("  AMNIGUARD — FORENSIC FILE INTEGRITY REPORT"); A(HR)
        A(f"  Report timestamp : {now.strftime('%Y-%m-%d %H:%M:%S')}")
        A(f"  Generated by     : {self.user['username']} ({self.user['role']})")
        A(f"  OS user          : {getpass.getuser()}")
        A(f"  Hostname         : {platform.node()}")
        A(f"  Platform         : {PLATFORM}  {platform.release()}")
        A(f"  Python           : {sys.version.split()[0]}")
        A(f"  Database         : {Database.DB_FILE}")
        chain_valid, broken = self.db.verify_chain()
        A(f"  Chain integrity  : {'INTACT' if chain_valid else f'BROKEN at #{broken}'}")
        A("")

        # ── Summary ──
        A(HR); A("  SUMMARY"); A(HR)
        A(f"  Total events       : {total}")
        A(f"  Baselined files    : {self.db.count_baselines()}")
        A("")
        A("  Severity breakdown:")
        for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            A(f"    {k:<10}: {sev_counts.get(k, 0)}")
        A("")
        A("  Event-type breakdown:")
        for k, v in sorted(type_counts.items()):
            A(f"    {k:<10}: {v}")
        A("")
        A("  Forensic verdict breakdown:")
        for k, v in verdict_counts.items():
            A(f"    {k:<10}: {v}")
        A("")

        # ── Timeline ──
        A(HR); A("  TIMELINE  (chronological)"); A(HR)
        for row in all_events:
            (id_, ts, etype, fpath, fname, fext, _oh, _nh, owner, pid,
             pname, _cmd, sev, _ds, _dl, _al, _mdiff, _mj) = row
            ts_s = (ts or "")[:19].replace("T", " ")
            A(f"  [{ts_s}]  #{id_:<5}  {etype:<9}  {sev:<8}  "
              f"{(fname or os.path.basename(fpath or ''))[:30]:<30}  "
              f"← {(pname or 'Unknown')[:20]}")
        A("")

        # ── Top affected files ──
        top = defaultdict(int)
        for row in all_events:
            top[row[3] or "?"] += 1
        A(HR); A("  TOP 20 AFFECTED FILES"); A(HR)
        for path, cnt in sorted(top.items(), key=lambda x: -x[1])[:20]:
            A(f"    {cnt:>4}  ×  {path}")
        A("")

        # ── Malicious / suspicious highlights ──
        A(HR); A("  SUSPICIOUS + MALICIOUS EVENTS"); A(HR)
        hi_count = 0
        for row in all_events:
            try:
                m = json.loads(row[17] or "{}")
                v = (m.get("forensic", {}) or {}).get("verdict", "")
            except Exception:
                v = ""
            if v in ("MALICIOUS", "SUSPICIOUS") or row[12] in ("CRITICAL", "HIGH"):
                hi_count += 1
                A(f"  #{row[0]:<5}  [{(row[1] or '')[:19].replace('T',' ')}]  "
                  f"{row[12]:<8} / {v or '-':<10}  {row[2]}  →  {row[3]}")
        if hi_count == 0:
            A("  (none)")
        A("")

        # ── Detailed events ──
        A(HR); A("  DETAILED EVENTS"); A(HR)
        for row in all_events:
            (id_, ts, etype, fpath, fname, fext, old_h, new_h, owner, pid,
             pname, cmd, sev, diff_sum, dl, al, mdiff, mj) = row
            try:
                _m_pre = json.loads(mj or "{}")
            except Exception:
                _m_pre = {}
            sev_reason = _m_pre.get("severity_reason") or ""
            A(f"\n  ── Event #{id_} " + "─" * (W - 14 - len(str(id_))))
            A(f"    Timestamp      : {ts}")
            A(f"    Event type     : {etype}")
            A(f"    Severity       : {sev}")
            if sev_reason:
                A(f"    Reason         : {sev_reason}")
            A(f"    File           : {fpath}")
            A(f"    Name           : {fname}")
            A(f"    Extension      : {fext or '-'}")
            A(f"    Owner          : {owner}")
            A(f"    Process        : {pname or 'Unknown'}  (PID {pid or 'N/A'})")
            A(f"    Command line   : {cmd or '-'}")
            if old_h or new_h:
                A(f"    Old SHA-256    : {old_h or '-'}")
                A(f"    New SHA-256    : {new_h or '-'}")

            if mdiff:
                A("")
                A("    ─ Metadata changes ─")
                try:
                    for k, pair in json.loads(mdiff).items():
                        A(f"      • {k}: {pair.get('old')!r} → {pair.get('new')!r}")
                except Exception:
                    A(f"      {mdiff}")

            if diff_sum:
                A("")
                A(f"    ─ Text diff ─ {diff_sum}")
                if dl:
                    A("      Deleted:")
                    for ln in dl.splitlines()[:40]:
                        A(f"        - {ln}")
                if al:
                    A("      Added:")
                    for ln in al.splitlines()[:40]:
                        A(f"        + {ln}")

            # Forensic reasoning
            try:
                m = json.loads(mj or "{}")
                attr = m.get("attribution") or {}
                if attr.get("summary"):
                    A("")
                    A(f"    Attribution    : {attr['summary']}")
                if attr.get("reasons"):
                    A("    ─ Attribution reasoning ─")
                    for r in attr.get("reasons", []):
                        A(f"      • {r}")
                if attr.get("candidates"):
                    A("    ─ Other candidate processes ─")
                    for c in attr["candidates"][:3]:
                        A(f"      [{c.get('score')}]  PID {c.get('pid')}  "
                          f"{c.get('name')}  |  {c.get('cmdline','')[:60]}")
                if m.get("timestomp", {}).get("suspected"):
                    A(f"    ─ Timestomp ─ {m['timestomp'].get('indicator','')}")
            except Exception:
                pass

        A("")
        A(HR); A("  END OF REPORT"); A(HR)
        return "\n".join(buf) + "\n"

    # ── JSON export ─────────────────────────────────────────────────────
    def _build_report_json(self):
        """Machine-readable structured export — includes every event row."""
        data = self._gather_report_data()
        now  = datetime.now()

        def row_to_dict(r):
            (id_, ts, etype, fpath, fname, fext, old_h, new_h, owner, pid,
             pname, cmd, sev, diff_sum, dl, al, mdiff, mj) = r
            try:
                meta_obj = json.loads(mj or "{}")
            except Exception:
                meta_obj = {}
            out = {
                "id":            id_,
                "timestamp":     ts,
                "event_type":    etype,
                "file_path":     fpath,
                "file_name":     fname,
                "file_extension":fext,
                "old_hash":      old_h,
                "new_hash":      new_h,
                "owner":         owner,
                "pid":           pid,
                "process_name":  pname,
                "command_line":  cmd,
                "severity":      sev,
                "severity_reason": meta_obj.get("severity_reason") or "",
                "diff_summary":  diff_sum,
                "deleted_lines": (dl.splitlines() if dl else []),
                "added_lines":   (al.splitlines() if al else []),
            }
            try:
                out["metadata_diff"] = json.loads(mdiff) if mdiff else {}
            except Exception:
                out["metadata_diff"] = mdiff
            out["metadata"] = meta_obj
            return out

        return {
            "report_type":      "AmniGuard Forensic JSON Export",
            "schema_version":   "1.0",
            "generated_at":     now.isoformat(timespec="seconds"),
            "generated_by":     self.user["username"],
            "generator_role":   self.user["role"],
            "os_user":          getpass.getuser(),
            "host":             platform.node(),
            "platform":         f"{PLATFORM} {platform.release()}",
            "python":           sys.version.split()[0],
            "database_path":    Database.DB_FILE,
            "chain_integrity":  "INTACT" if data["chain_valid"]
                                else f"BROKEN@{data['chain_broken']}",
            "summary": {
                "total_events":       len(data["rows"]),
                "baselined_files":    self.db.count_baselines(),
                "severity_counts":    data["sev_counts"],
                "event_type_counts":  data["type_counts"],
                "noise_suppressed":   data["noise_count"],
                "key_incident_count": len(data["key_events"]),
            },
            "top_files": [
                {"path": p, "count": c}
                for p, c in sorted(data["top_files"].items(),
                                   key=lambda x: -x[1])[:20]
            ],
            "key_incidents": [row_to_dict(r) for r in data["key_events"]],
            "events":        [row_to_dict(r) for r in data["rows"]],
        }

    # ── PDF report (reportlab) ──────────────────────────────────────────
    def _build_report_pdf(self, fp):
        """Professional, paginated PDF — executive summary + key incidents."""
        if not REPORTLAB_OK:
            raise RuntimeError("reportlab is not installed (pip install reportlab)")

        from reportlab.lib.pagesizes import A4
        from reportlab.lib import colors as rl_colors
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                        Table, TableStyle, PageBreak, KeepTogether)

        data = self._gather_report_data()
        now  = datetime.now()

        DARK    = rl_colors.HexColor("#0d1117")
        PANEL   = rl_colors.HexColor("#1a2332")
        CARD    = rl_colors.HexColor("#273349")
        BLUEC   = rl_colors.HexColor("#58a6ff")
        RED_C   = rl_colors.HexColor("#f85149")
        AMB_C   = rl_colors.HexColor("#d29922")
        GRN_C   = rl_colors.HexColor("#3fb950")
        WH      = rl_colors.HexColor("#e6edf3")
        MUT     = rl_colors.HexColor("#8b949e")

        doc = SimpleDocTemplate(
            fp, pagesize=A4,
            leftMargin=16*mm, rightMargin=16*mm,
            topMargin=16*mm, bottomMargin=16*mm,
            title="AmniGuard Forensic Report",
            author=self.user["username"],
        )

        base = getSampleStyleSheet()
        h1 = ParagraphStyle("h1", parent=base["Heading1"],
                            fontName="Helvetica-Bold", fontSize=20,
                            textColor=BLUEC, spaceAfter=2, leading=22)
        h2 = ParagraphStyle("h2", parent=base["Heading2"],
                            fontName="Helvetica-Bold", fontSize=13,
                            textColor=BLUEC, spaceBefore=10, spaceAfter=6,
                            borderPadding=(0, 0, 3, 0))
        h3 = ParagraphStyle("h3", parent=base["Heading3"],
                            fontName="Helvetica-Bold", fontSize=11,
                            textColor=WH, spaceBefore=6, spaceAfter=3)
        body = ParagraphStyle("body", parent=base["Normal"],
                              fontName="Helvetica", fontSize=9.5,
                              textColor=rl_colors.HexColor("#444444"),
                              leading=13)
        small = ParagraphStyle("small", parent=body, fontSize=8.2,
                               textColor=MUT, leading=10)
        mono = ParagraphStyle("mono", parent=body, fontName="Courier",
                              fontSize=8, textColor=rl_colors.HexColor("#222"),
                              leading=10)
        banner = ParagraphStyle("banner", parent=body,
                                fontName="Helvetica-Bold", fontSize=9.5,
                                textColor=rl_colors.white, leading=12,
                                alignment=1)

        story = []

        # ── Title banner ──
        story.append(Paragraph("AmniGuard — Forensic File-Integrity Report", h1))
        story.append(Paragraph(
            f"Generated {now.strftime('%Y-%m-%d %H:%M:%S')} &nbsp;•&nbsp; "
            f"Analyst: <b>{self.user['username']}</b> ({self.user['role']})",
            small))
        story.append(Spacer(1, 6))

        # Case metadata table
        chain_txt = ("INTACT" if data["chain_valid"]
                     else f"BROKEN@#{data['chain_broken']}")
        case_rows = [
            ["Host",          platform.node(),                 "Python",   sys.version.split()[0]],
            ["OS user",       getpass.getuser(),               "Platform", f"{PLATFORM} {platform.release()}"],
            ["Database",      os.path.basename(Database.DB_FILE), "Chain",    chain_txt],
        ]
        case_tbl = Table(case_rows, colWidths=[24*mm, 60*mm, 22*mm, 60*mm])
        case_tbl.setStyle(TableStyle([
            ("FONT",        (0,0),(-1,-1),"Helvetica",8.5),
            ("TEXTCOLOR",   (0,0),(0,-1), BLUEC),
            ("TEXTCOLOR",   (2,0),(2,-1), BLUEC),
            ("FONTNAME",    (0,0),(0,-1),"Helvetica-Bold"),
            ("FONTNAME",    (2,0),(2,-1),"Helvetica-Bold"),
            ("BACKGROUND",  (0,0),(-1,-1), rl_colors.HexColor("#f4f6fa")),
            ("BOX",         (0,0),(-1,-1), 0.25, rl_colors.HexColor("#cbd5e1")),
            ("INNERGRID",   (0,0),(-1,-1), 0.2,  rl_colors.HexColor("#dbe3ef")),
            ("VALIGN",      (0,0),(-1,-1),"MIDDLE"),
            ("LEFTPADDING", (0,0),(-1,-1), 6),
            ("RIGHTPADDING",(0,0),(-1,-1), 6),
            ("TOPPADDING",  (0,0),(-1,-1), 3),
            ("BOTTOMPADDING",(0,0),(-1,-1),3),
        ]))
        story.append(case_tbl)
        story.append(Spacer(1, 10))

        # ── Executive summary (KPI grid) ──
        story.append(Paragraph("Executive Summary", h2))

        total = len(data["rows"])
        sev   = data["sev_counts"]
        kpi_rows = [[
            Paragraph(f"<b>{total}</b><br/><font size=7 color='#666'>TOTAL EVENTS</font>", banner),
            Paragraph(f"<b>{sev.get('CRITICAL',0)}</b><br/><font size=7 color='#fecaca'>CRITICAL</font>", banner),
            Paragraph(f"<b>{sev.get('HIGH',0)}</b><br/><font size=7 color='#fde68a'>HIGH</font>", banner),
            Paragraph(f"<b>{sev.get('MEDIUM',0)}</b><br/><font size=7 color='#bfdbfe'>MEDIUM</font>", banner),
            Paragraph(f"<b>{sev.get('LOW',0)}</b><br/><font size=7 color='#bbf7d0'>LOW</font>", banner),
            Paragraph(f"<b>{len(data['key_events'])}</b><br/><font size=7 color='#ffffff'>KEY INCIDENTS</font>", banner),
        ]]
        kpi_tbl = Table(kpi_rows, colWidths=[28*mm]*6, rowHeights=[16*mm])
        kpi_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0,0),(0,0), rl_colors.HexColor("#334155")),
            ("BACKGROUND", (1,0),(1,0), RED_C),
            ("BACKGROUND", (2,0),(2,0), AMB_C),
            ("BACKGROUND", (3,0),(3,0), BLUEC),
            ("BACKGROUND", (4,0),(4,0), GRN_C),
            ("BACKGROUND", (5,0),(5,0), rl_colors.HexColor("#1e293b")),
            ("VALIGN",     (0,0),(-1,-1), "MIDDLE"),
            ("ALIGN",      (0,0),(-1,-1), "CENTER"),
            ("BOX",        (0,0),(-1,-1), 0.1, rl_colors.white),
            ("INNERGRID",  (0,0),(-1,-1), 0.1, rl_colors.white),
        ]))
        story.append(kpi_tbl)
        story.append(Spacer(1, 10))

        # Event-type breakdown
        story.append(Paragraph("Event-Type Breakdown", h3))
        et_rows = [["Event type", "Count", "Share"]]
        for k, v in sorted(data["type_counts"].items(), key=lambda x: -x[1]):
            pct = (100.0 * v / total) if total else 0
            et_rows.append([k, str(v), f"{pct:.1f}%"])
        if len(et_rows) == 1:
            et_rows.append(["(no events)", "0", "—"])
        et_tbl = Table(et_rows, colWidths=[60*mm, 28*mm, 28*mm])
        et_tbl.setStyle(TableStyle([
            ("FONT",         (0,0),(-1,-1), "Helvetica", 9),
            ("BACKGROUND",   (0,0),(-1,0),  rl_colors.HexColor("#1e293b")),
            ("TEXTCOLOR",    (0,0),(-1,0),  rl_colors.white),
            ("FONTNAME",     (0,0),(-1,0),  "Helvetica-Bold"),
            ("ROWBACKGROUNDS", (0,1),(-1,-1),
                [rl_colors.HexColor("#ffffff"), rl_colors.HexColor("#f1f5f9")]),
            ("BOX",          (0,0),(-1,-1), 0.3, rl_colors.HexColor("#94a3b8")),
            ("INNERGRID",    (0,0),(-1,-1), 0.15, rl_colors.HexColor("#cbd5e1")),
            ("LEFTPADDING",  (0,0),(-1,-1), 6),
            ("TOPPADDING",   (0,0),(-1,-1), 4),
            ("BOTTOMPADDING",(0,0),(-1,-1), 4),
        ]))
        story.append(et_tbl)
        story.append(Spacer(1, 8))
        story.append(Paragraph(
            f"<i>{data['noise_count']} low-priority / routine events were filtered "
            f"from the incident list below; full record is retained in the "
            f"tamper-evident audit chain.</i>", small))

        # ── Top affected files ──
        story.append(PageBreak())
        story.append(Paragraph("Top Affected Files", h2))
        tf_rows = [["#", "Events", "Path"]]
        for i, (p, c) in enumerate(sorted(data["top_files"].items(),
                                          key=lambda x: -x[1])[:15], 1):
            tf_rows.append([str(i), str(c), Paragraph(p, mono)])
        if len(tf_rows) == 1:
            tf_rows.append(["—", "0", "(none)"])
        tf_tbl = Table(tf_rows, colWidths=[10*mm, 18*mm, 150*mm])
        tf_tbl.setStyle(TableStyle([
            ("FONT",         (0,0),(-1,-1), "Helvetica", 9),
            ("BACKGROUND",   (0,0),(-1,0),  rl_colors.HexColor("#1e293b")),
            ("TEXTCOLOR",    (0,0),(-1,0),  rl_colors.white),
            ("FONTNAME",     (0,0),(-1,0),  "Helvetica-Bold"),
            ("ROWBACKGROUNDS", (0,1),(-1,-1),
                [rl_colors.HexColor("#ffffff"), rl_colors.HexColor("#f8fafc")]),
            ("INNERGRID",    (0,0),(-1,-1), 0.15, rl_colors.HexColor("#cbd5e1")),
            ("BOX",          (0,0),(-1,-1), 0.3,  rl_colors.HexColor("#94a3b8")),
            ("VALIGN",       (0,0),(-1,-1), "TOP"),
            ("LEFTPADDING",  (0,0),(-1,-1), 5),
        ]))
        story.append(tf_tbl)
        story.append(Spacer(1, 12))

        # ── Key incidents ──
        story.append(Paragraph("Key Incidents", h2))
        story.append(Paragraph(
            "Events with severity CRITICAL / HIGH, or that carry a concrete "
            "content or metadata change. Listed chronologically.", small))
        story.append(Spacer(1, 6))

        sev_color = {
            "CRITICAL": RED_C,
            "HIGH":     AMB_C,
            "MEDIUM":   BLUEC,
            "LOW":      GRN_C,
        }

        if not data["key_events"]:
            story.append(Paragraph(
                "<i>No high-severity or content-changing events recorded.</i>",
                body))

        for row in data["key_events"][:80]:       # cap to keep PDF manageable
            (id_, ts, etype, fpath, fname, fext, old_h, new_h, owner, pid,
             pname, cmd, sev_v, diff_sum, dl, al, mdiff, mj) = row

            card = []
            ts_s = (ts or "")[:19].replace("T", " ")
            sev_bg = sev_color.get(sev_v, MUT)
            head_rows = [[
                Paragraph(f"<b>#{id_}</b>  <font size=8>{ts_s}</font>", banner),
                Paragraph(f"<b>{etype}</b>", banner),
                Paragraph(f"<b>{sev_v}</b>", banner),
            ]]
            head_tbl = Table(head_rows, colWidths=[70*mm, 50*mm, 58*mm],
                             rowHeights=[7*mm])
            head_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0,0),(0,0), rl_colors.HexColor("#334155")),
                ("BACKGROUND", (1,0),(1,0), rl_colors.HexColor("#475569")),
                ("BACKGROUND", (2,0),(2,0), sev_bg),
                ("VALIGN",     (0,0),(-1,-1), "MIDDLE"),
                ("ALIGN",      (0,0),(-1,-1), "CENTER"),
                ("BOX",        (0,0),(-1,-1), 0.1, rl_colors.white),
            ]))
            card.append(head_tbl)

            try:
                _meta = json.loads(mj or "{}")
            except Exception:
                _meta = {}
            _attr = _meta.get("attribution") or {}
            _conf = (_attr.get("confidence") or "").lower()
            _conf_hex = {"high": "#047857", "medium": "#b45309", "low": "#b91c1c"}.get(
                _conf, "#475569")
            _attr_summary = _attr.get("summary") or (
                f"{pname or 'Unknown'}  (PID {pid or 'N/A'})")

            _sev_reason = _meta.get("severity_reason") or ""
            _sev_hex    = {"CRITICAL": "#b91c1c", "HIGH": "#b45309",
                           "MEDIUM": "#1d4ed8", "LOW": "#047857"}.get(sev_v, "#475569")

            det_rows = [
                ["File",    Paragraph(self._pdf_escape(fpath or "—"), mono)],
                ["Owner",   owner or "—"],
                ["Process", f"{self._pdf_escape(pname or 'Unknown')}  (PID {pid or 'N/A'})"],
                ["Attrib.", Paragraph(
                    f"<font color='{_conf_hex}'><b>{self._pdf_escape(_attr_summary)}</b></font>",
                    body)],
            ]
            if _sev_reason:
                det_rows.insert(0, ["Reason", Paragraph(
                    f"<font color='{_sev_hex}'><b>{self._pdf_escape(_sev_reason)}</b></font>",
                    body)])
            if cmd:
                det_rows.append(["Cmdline", Paragraph(self._pdf_escape(cmd[:240]), mono)])
            if old_h or new_h:
                det_rows.append(["SHA-256",
                    Paragraph(
                        f"old: {old_h or '—'}<br/>new: {new_h or '—'}", mono)])
            det_tbl = Table(det_rows, colWidths=[22*mm, 156*mm])
            det_tbl.setStyle(TableStyle([
                ("FONT",         (0,0),(-1,-1), "Helvetica", 8.5),
                ("FONTNAME",     (0,0),(0,-1),  "Helvetica-Bold"),
                ("TEXTCOLOR",    (0,0),(0,-1),  BLUEC),
                ("BACKGROUND",   (0,0),(-1,-1), rl_colors.HexColor("#fbfcff")),
                ("INNERGRID",    (0,0),(-1,-1), 0.12, rl_colors.HexColor("#d8dee9")),
                ("BOX",          (0,0),(-1,-1), 0.25, rl_colors.HexColor("#94a3b8")),
                ("VALIGN",       (0,0),(-1,-1), "TOP"),
                ("LEFTPADDING",  (0,0),(-1,-1), 5),
                ("TOPPADDING",   (0,0),(-1,-1), 3),
                ("BOTTOMPADDING",(0,0),(-1,-1), 3),
            ]))
            card.append(det_tbl)

            # Metadata diff
            if mdiff:
                card.append(Spacer(1, 3))
                card.append(Paragraph("<b>Metadata changes</b>", h3))
                try:
                    mp = json.loads(mdiff)
                    md_rows = [["Field", "Old", "New"]]
                    for k, pair in list(mp.items())[:30]:
                        md_rows.append([
                            k,
                            Paragraph(str(pair.get("old"))[:120], mono),
                            Paragraph(str(pair.get("new"))[:120], mono),
                        ])
                    md_tbl = Table(md_rows, colWidths=[40*mm, 69*mm, 69*mm])
                    md_tbl.setStyle(TableStyle([
                        ("FONT",       (0,0),(-1,-1),"Helvetica", 8),
                        ("BACKGROUND", (0,0),(-1,0), rl_colors.HexColor("#1e293b")),
                        ("TEXTCOLOR",  (0,0),(-1,0), rl_colors.white),
                        ("FONTNAME",   (0,0),(-1,0), "Helvetica-Bold"),
                        ("ROWBACKGROUNDS",(0,1),(-1,-1),
                            [rl_colors.HexColor("#ffffff"), rl_colors.HexColor("#fef3c7")]),
                        ("INNERGRID",  (0,0),(-1,-1), 0.12, rl_colors.HexColor("#d8dee9")),
                        ("BOX",        (0,0),(-1,-1), 0.25, rl_colors.HexColor("#94a3b8")),
                        ("VALIGN",     (0,0),(-1,-1), "TOP"),
                    ]))
                    card.append(md_tbl)
                except Exception:
                    card.append(Paragraph(str(mdiff)[:500], mono))

            # Text diff
            if diff_sum:
                card.append(Spacer(1, 3))
                card.append(Paragraph(
                    f"<b>Text diff</b> — <font color='#666'>{diff_sum}</font>", h3))
                diff_body = []
                if dl:
                    for ln in dl.splitlines()[:25]:
                        diff_body.append(
                            f"<font color='#b91c1c'>- {self._pdf_escape(ln)}</font>")
                if al:
                    for ln in al.splitlines()[:25]:
                        diff_body.append(
                            f"<font color='#047857'>+ {self._pdf_escape(ln)}</font>")
                if diff_body:
                    card.append(Paragraph("<br/>".join(diff_body), mono))

            # Attribution reasoning
            try:
                m = json.loads(mj or "{}")
                attr = m.get("attribution") or {}
                if attr.get("reasons"):
                    card.append(Spacer(1, 3))
                    card.append(Paragraph("<b>Attribution reasoning</b>", h3))
                    reasons_html = "<br/>".join(
                        f"• {self._pdf_escape(r)}" for r in attr.get("reasons", []))
                    card.append(Paragraph(reasons_html, small))
                if m.get("timestomp", {}).get("suspected"):
                    card.append(Paragraph(
                        f"<b>Timestomp:</b> "
                        f"{self._pdf_escape(m['timestomp'].get('indicator',''))}",
                        small))
            except Exception:
                pass

            card.append(Spacer(1, 10))
            story.append(KeepTogether(card))

        # ── Footer page ──
        story.append(PageBreak())
        story.append(Paragraph("Chain-of-Custody Notes", h2))
        chain_blob = (
            "All events recorded by AmniGuard are written to a tamper-evident, "
            "HMAC-chained SQLite ledger. Each row includes the SHA-256 hash of "
            "the prior row and an HMAC over the payload. Any silent modification "
            "or deletion breaks the chain, which is re-verified on every report."
            f"<br/><br/><b>Verification on this report:</b> "
            f"{'✓ chain INTACT' if data['chain_valid'] else '✗ chain BROKEN at #' + str(data['chain_broken'])}."
        )
        story.append(Paragraph(chain_blob, body))
        story.append(Spacer(1, 8))
        story.append(Paragraph(
            "This PDF is a human-readable summary. The companion JSON/TXT "
            "export contains the full, unfiltered record and should be "
            "retained alongside this document.", small))

        def _page_decorator(canv, _doc):
            canv.saveState()
            canv.setFont("Helvetica", 8)
            canv.setFillColor(MUT)
            canv.drawString(16*mm, 10*mm,
                f"AmniGuard • {now.strftime('%Y-%m-%d %H:%M')} • {self.user['username']}")
            canv.drawRightString(doc.pagesize[0] - 16*mm, 10*mm,
                f"Page {canv.getPageNumber()}")
            canv.setStrokeColor(rl_colors.HexColor("#cbd5e1"))
            canv.line(16*mm, 12*mm, doc.pagesize[0] - 16*mm, 12*mm)
            canv.restoreState()

        doc.build(story, onFirstPage=_page_decorator, onLaterPages=_page_decorator)

    @staticmethod
    def _pdf_escape(s):
        if s is None:
            return ""
        return (str(s).replace("&", "&amp;").replace("<", "&lt;")
                      .replace(">", "&gt;"))

    def _create_user(self):
        u = self.nu_var.get().strip()
        p = self.np_var.get()
        r = self.role_var.get()
        if not u or not p:
            messagebox.showwarning("Error", "Username and password are required.")
            return
        if self.db.create_user(u, p, r):
            self.db.log_action(self.user["username"], "CREATE_USER", f"{u} ({r})")
            messagebox.showinfo("User Created", f"✓  User '{u}' created with role '{r}'.")
            self.nu_var.set(""); self.np_var.set("")
        else:
            messagebox.showerror("Error", f"Username '{u}' already exists.")

    def _logout(self):
        if messagebox.askyesno("Logout", "Log out of AmniGuard?"):
            self.db.log_action(self.user["username"], "LOGOUT", "")
            if self.live:
                self.watcher.stop()
            self.root.destroy()

    # ── ALERT QUEUE POLLING ───────────────────────────────────────────────
    def _poll(self):
        drained = 0
        try:
            while drained < 50:                  # cap per tick to keep UI smooth
                alert = self.alert_q.get_nowait()
                self._insert_dashboard_alert(alert)
                drained += 1
        except queue.Empty:
            pass
        if drained and not self._stats_dirty:
            self._stats_dirty = True
            self.root.after(self.STATS_PERIOD_MS, self._refresh_stats_coalesced)
        self.root.after(self.POLL_MS, self._poll)

    def _refresh_stats_coalesced(self):
        self._stats_dirty = False
        self._refresh_stats()

    def _insert_dashboard_alert(self, a):
        ts   = a["timestamp"].replace("T", " ")[:19]
        sev  = a["severity"]
        name = a.get("file_name") or os.path.basename(a["file_path"])
        ext  = a.get("file_extension") or ""
        ts_flag = "⚠ YES" if a.get("timestomp") else "—"
        conf_badge = {
            "high":   "●",     # filled — strong evidence
            "medium": "◐",     # half — single-signal
            "low":    "○",     # hollow — fallback
        }.get((a.get("attribution_confidence") or "").lower(), "·")
        proc_col = f"{conf_badge} {a.get('process_name','?')} [{a.get('pid','?')}]"
        sev_icon = {"CRITICAL": "🔴", "HIGH": "🟠",
                    "MEDIUM": "🟡", "LOW": "🟢"}.get(sev, "•")
        ev_icon  = {"CREATED": "+", "MODIFIED": "✎",
                    "DELETED": "✗", "MOVED": "→"}.get(a["event_type"], "•")
        # Metadata-only edits are surfaced with a clearer label so the analyst
        # can distinguish "EXIF/ACL touch" from a real content change.
        if a.get("metadata_only"):
            ev_label = f"⚙ METADATA"
        else:
            ev_label = f"{ev_icon} {a['event_type']}"
        diff_flag = "✎" if a.get("diff_summary") else ("⚙" if a.get("metadata_diff_count") else "—")

        iid = self.dash_tree.insert(
            "", 0,
            values=(ts, f"{sev_icon} {sev}", ev_label,
                    name, ext,
                    proc_col, a.get("owner", "N/A"), ts_flag, diff_flag),
            tags=(sev,)
        )
        self._alert_rows.append(iid)
        if len(self._alert_rows) > 500:
            try:
                self.dash_tree.delete(self._alert_rows.pop(0))
            except tk.TclError:
                pass

        n = len(self._alert_rows)
        self.alert_count.config(text=f"{n} alert{'s' if n != 1 else ''}")
        lat = a.get("latency_ms")
        lat_str = f"  ({lat} ms)" if lat is not None else ""
        extras = []
        if a.get("diff_summary"):
            extras.append(a["diff_summary"])
        if a.get("metadata_diff_count"):
            extras.append(f"{a['metadata_diff_count']} metadata field(s) changed")
        extras_str = f"  —  {' | '.join(extras)}" if extras else ""
        self._status(f"[{sev}]  {a['event_type']}  →  {name}{extras_str}{lat_str}")

        # Surface the *reason* the severity ladder picked this band — gives
        # the analyst the WHY ("82% of file content removed") without making
        # them open the popup.
        sev_reason = a.get("severity_reason")
        if sev_reason:
            self._status(f"  ↳ Reason: {sev_reason}")

        if a.get("forensic_flag"):
            self._status(f"🔴 FORENSIC FLAG: {a['forensic_flag']}")

        # ── In-app popup + sound ──────────────────────────────────────────
        # Final step: surface the event as a transient on-top toast and a
        # short alert beep. Both helpers fail soft — any exception here
        # MUST NOT corrupt the dashboard row we just inserted, so we
        # swallow errors and only log them via _status.
        try:
            self._play_alert_sound(sev)
        except Exception as e:                     # noqa: BLE001
            self._status(f"  (sound suppressed: {e})")
        try:
            self._show_in_app_notification(a)
        except Exception as e:                     # noqa: BLE001
            self._status(f"  (popup suppressed: {e})")

    # ── In-app notification helpers ───────────────────────────────────────
    # These are intentionally kept next to _insert_dashboard_alert (their
    # only caller) so the alert-rendering path can be read top-to-bottom.
    # They DO NOT touch monitoring, baselining, attribution, the DB, the
    # audit chain, reports, or auth — they only render UI on the Tk thread.

    # Severity → MessageBeep tone. We use winsound.MessageBeep because it's
    # non-blocking on Windows (returns immediately, kernel handles playback)
    # and respects the user's system volume / mute setting. The constants
    # exist in winsound on every supported Python build.
    _SOUND_MAP = {
        "CRITICAL": 0x00000010,   # MB_ICONHAND   — sharp error tone
        "HIGH":     0x00000030,   # MB_ICONEXCLAMATION
        "MEDIUM":   0x00000040,   # MB_ICONASTERISK
        "LOW":      0x00000000,   # MB_OK         — soft default chime
    }

    def _play_alert_sound(self, severity):
        """Play a short, non-blocking beep keyed to severity.

        Failure modes intentionally swallowed:
          * winsound not importable (non-Windows) → WINSOUND_OK is False
          * audio subsystem unavailable / muted   → MessageBeep returns
            False but does not raise
          * any other RuntimeError                → caught here so the
            popup and the dashboard insert continue unaffected
        """
        if not WINSOUND_OK:
            return
        if getattr(self, "_sound_muted", False):
            return
        # Throttle: a tight burst of events would otherwise queue dozens of
        # beeps. Cap to one beep every 250 ms — still audible per-event
        # under normal use, silent during a flood.
        now = time.monotonic()
        last = getattr(self, "_last_sound_ts", 0.0)
        if now - last < 0.25:
            return
        self._last_sound_ts = now
        try:
            winsound.MessageBeep(self._SOUND_MAP.get(severity, 0))
        except Exception:                          # noqa: BLE001
            # Some headless / locked-down Windows builds raise here.
            # Silently disable sound for the rest of the session.
            self._sound_muted = True

    def _show_in_app_notification(self, alert):
        """Render a small, on-top, auto-closing toast inside the app.

        Stacks vertically against the top-right corner of the main window.
        Rate-limited to MAX_TOASTS visible at once — extra events still
        update the dashboard row (already done above) but skip the toast
        so a burst of file activity cannot freeze the GUI under a flood
        of Toplevels.
        """
        MAX_TOASTS    = 4
        TOAST_LIFE_MS = 4500          # auto-close after 4.5 s
        TOAST_W       = 360
        TOAST_H       = 110
        GAP           = 8

        # Initialise the toast registry on first use.
        toasts = getattr(self, "_active_toasts", None)
        if toasts is None:
            toasts = []
            self._active_toasts = toasts

        # Drop refs to toasts the user already closed/destroyed so the
        # length check below stays accurate.
        toasts[:] = [t for t in toasts if t and t.winfo_exists()]
        if len(toasts) >= MAX_TOASTS:
            return

        sev   = alert.get("severity", "LOW")
        ev    = alert.get("event_type", "EVENT")
        fname = alert.get("file_name") or os.path.basename(
            alert.get("file_path", "") or "")
        pname = alert.get("process_name") or "—"
        rsn   = alert.get("severity_reason") or alert.get(
            "attribution_summary") or ""

        sev_color = {
            "CRITICAL": RED,
            "HIGH":     "#f59e0b",
            "MEDIUM":   YELLOW,
            "LOW":      GREEN,
        }.get(sev, BLUE)
        sev_icon = {"CRITICAL": "🔴", "HIGH": "🟠",
                    "MEDIUM": "🟡", "LOW": "🟢"}.get(sev, "•")
        ev_icon = {"CREATED": "+", "MODIFIED": "✎",
                   "DELETED": "✗", "MOVED": "→"}.get(ev, "•")

        # Build the Toplevel. transient(self.root) ties it to the main
        # window so it travels with focus and minimises with the app.
        toast = tk.Toplevel(self.root)
        toast.withdraw()                           # avoid flicker on first paint
        toast.overrideredirect(True)               # no titlebar — toast look
        try:
            toast.transient(self.root)
            toast.attributes("-topmost", True)
        except tk.TclError:
            pass

        # Coloured edge + dark body — matches existing dashboard theme.
        outer = tk.Frame(toast, bg=sev_color, bd=0)
        outer.pack(fill=tk.BOTH, expand=True)
        body  = tk.Frame(outer, bg=BG_PANEL, bd=0)
        body.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)

        header = tk.Frame(body, bg=BG_PANEL)
        header.pack(fill=tk.X, padx=10, pady=(8, 2))
        tk.Label(header,
                 text=f"{sev_icon}  {sev}  ·  {ev_icon} {ev}",
                 font=("Segoe UI", 10, "bold"),
                 bg=BG_PANEL, fg=sev_color, anchor=tk.W
                 ).pack(side=tk.LEFT)
        # Manual close button — small × in the top-right.
        close_btn = tk.Label(header, text="✕",
                             font=("Segoe UI", 9, "bold"),
                             bg=BG_PANEL, fg=FG_DIM, cursor="hand2")
        close_btn.pack(side=tk.RIGHT)
        close_btn.bind("<Button-1>", lambda _e: self._dismiss_toast(toast))

        tk.Label(body, text=fname, font=("Segoe UI", 10),
                 bg=BG_PANEL, fg=FG_MAIN, anchor=tk.W,
                 wraplength=TOAST_W - 24, justify=tk.LEFT
                 ).pack(fill=tk.X, padx=10, pady=(0, 1))
        tk.Label(body, text=f"Process: {pname}",
                 font=("Segoe UI", 8), bg=BG_PANEL, fg=FG_DIM, anchor=tk.W
                 ).pack(fill=tk.X, padx=10)
        if rsn:
            tk.Label(body, text=f"↳ {rsn}",
                     font=("Segoe UI", 8), bg=BG_PANEL, fg=FG_DIMMER,
                     anchor=tk.W, wraplength=TOAST_W - 24, justify=tk.LEFT
                     ).pack(fill=tk.X, padx=10, pady=(0, 8))

        # Position: stacked top-right of the main window. We compute the
        # y-offset from the live registry so toasts cascade rather than
        # overlap. winfo_rootx/y already account for window-manager chrome.
        try:
            self.root.update_idletasks()
            rx = self.root.winfo_rootx() + self.root.winfo_width()
            ry = self.root.winfo_rooty()
        except tk.TclError:
            rx, ry = 100, 100
        x = max(0, rx - TOAST_W - 18)
        y = ry + 70 + len(toasts) * (TOAST_H + GAP)
        toast.geometry(f"{TOAST_W}x{TOAST_H}+{x}+{y}")
        toast.deiconify()

        toasts.append(toast)

        # Auto-close. Tk's root.after is the safe (UI-thread) timer — no
        # threads spawned, no monitoring impact.
        toast.after(TOAST_LIFE_MS,
                    lambda t=toast: self._dismiss_toast(t))

        # Click-to-dismiss anywhere on the toast.
        for w in (outer, body, header):
            w.bind("<Button-1>", lambda _e, t=toast: self._dismiss_toast(t))

    def _dismiss_toast(self, toast):
        """Tear down a single toast and re-flow the remaining stack."""
        try:
            if toast and toast.winfo_exists():
                toast.destroy()
        except tk.TclError:
            pass
        toasts = getattr(self, "_active_toasts", None) or []
        toasts[:] = [t for t in toasts if t and t.winfo_exists()]
        # Re-pack the survivors so there's no gap where the closed one was.
        TOAST_W = 360; TOAST_H = 110; GAP = 8
        try:
            self.root.update_idletasks()
            rx = self.root.winfo_rootx() + self.root.winfo_width()
            ry = self.root.winfo_rooty()
        except tk.TclError:
            return
        x = max(0, rx - TOAST_W - 18)
        for i, t in enumerate(toasts):
            try:
                t.geometry(f"{TOAST_W}x{TOAST_H}+{x}+{ry + 70 + i*(TOAST_H+GAP)}")
            except tk.TclError:
                pass

    # ── DATA REFRESHES ─────────────────────────────────────────────────────
    def _refresh_stats(self):
        files = self.db.count_baselines()
        sev   = self.db.count_by_severity()
        total = sum(sev.values())

        self._svars["files"].set(str(files))
        self._svars["events"].set(str(total))
        for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            self._svars[k.lower()].set(str(sev.get(k, 0)))

        # KPI card strip (dashboard)
        if hasattr(self, "_kpi_vars"):
            self._kpi_vars["files"].set(str(files))
            self._kpi_vars["events"].set(str(total))
            for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                self._kpi_vars[k.lower()].set(str(sev.get(k, 0)))

    def _refresh_events(self):
        ftext = self.filter_var.get().lower() if hasattr(self, "filter_var") else ""
        for item in self.ev_tree.get_children():
            self.ev_tree.delete(item)
        for e in self.db.get_events():
            (id_, ts, etype, fpath, old_h, new_h, owner, pid, sev, _meta,
             fname, fext, pname, cmd,
             diff_sum, _dl, _al, _mdiff) = e
            if ftext and ftext not in (
                (fpath or "") + etype + (owner or "") + sev +
                (pname or "") + (cmd or "")
            ).lower():
                continue
            delta = "✎" if diff_sum else "—"
            self.ev_tree.insert("", tk.END, values=(
                id_,
                (ts[:19].replace("T", " ") if ts else ""),
                etype, sev,
                fname or os.path.basename(fpath or ""),
                fext or os.path.splitext(fpath or "")[1],
                fpath,
                (pname or "Unknown"),
                pid or "—",
                owner or "—",
                delta,
            ), tags=(sev,))

    def _refresh_chart(self):
        for w in self.chart_area.winfo_children():
            w.destroy()

        rows       = self.db.events_for_chart()
        sev_counts = self.db.count_by_severity()

        if not rows and not sev_counts:
            ph = tk.Frame(self.chart_area, bg=BG_PANEL)
            ph.pack(expand=True)
            tk.Label(ph, text="📊", font=("Segoe UI", 52),
                     bg=BG_PANEL, fg=BORDER).pack(pady=(60, 10))
            tk.Label(ph, text="No events recorded yet",
                     font=("Segoe UI", 13), bg=BG_PANEL, fg=FG_DIM).pack()
            tk.Label(ph, text="Start monitoring and modify some files to populate the timeline.",
                     font=("Segoe UI", 9), bg=BG_PANEL, fg=FG_DIMMER).pack(pady=5)
            return

        palette = {
            "CREATED":  "#3fb950",   # green
            "MODIFIED": "#d29922",   # amber
            "DELETED":  "#f85149",   # red
            "MOVED":    "#58a6ff",   # blue
        }
        sev_palette = {
            "CRITICAL": "#f85149",
            "HIGH":     "#d29922",
            "MEDIUM":   "#58a6ff",
            "LOW":      "#3fb950",
        }

        # ── Figure with 2 subplots (stacked line/area + severity donut) ──
        fig = Figure(figsize=(12, 6.2), facecolor=BG_PANEL, dpi=100)
        gs  = fig.add_gridspec(1, 3, width_ratios=[2.4, 0.05, 1.0],
                                wspace=0.05, left=0.07, right=0.97,
                                top=0.88, bottom=0.18)
        ax_l = fig.add_subplot(gs[0, 0], facecolor=BG_DARK)
        ax_r = fig.add_subplot(gs[0, 2], facecolor=BG_PANEL)

        # ── Left: stacked area chart of events-per-day ──
        if rows:
            days = sorted({r[0] for r in rows})
            idx  = {d: i for i, d in enumerate(days)}
            type_data = defaultdict(lambda: [0] * len(days))
            for day, etype, cnt in rows:
                type_data[etype][idx[day]] = cnt

            x = list(range(len(days)))
            stack_keys = [k for k in ("CREATED", "MODIFIED", "MOVED", "DELETED")
                          if k in type_data]
            stack_vals = [type_data[k] for k in stack_keys]
            stack_cols = [palette.get(k, FG_DIM) for k in stack_keys]

            ax_l.stackplot(x, *stack_vals, labels=stack_keys, colors=stack_cols,
                           alpha=0.80, edgecolor=BG_PANEL, linewidth=1.1)
            # Glow line on top of stack
            totals = [sum(col) for col in zip(*stack_vals)] if stack_vals else [0] * len(days)
            ax_l.plot(x, totals, color="#e6edf3", linewidth=1.8, alpha=0.9)
            ax_l.scatter(x, totals, color="#e6edf3", s=28, zorder=5,
                         edgecolor=BG_PANEL, linewidth=1.2)

            total_n = sum(totals)
            ax_l.set_title(f"File Integrity Events — Daily Activity   "
                           f"  ({total_n} event{'s' if total_n != 1 else ''} across {len(days)} day{'s' if len(days) != 1 else ''})",
                           color=FG_MAIN, fontsize=12.5, fontweight="bold",
                           loc="left", pad=14)
            ax_l.set_xlabel("Date",         color=FG_DIM, fontsize=9, labelpad=8)
            ax_l.set_ylabel("Event Count",  color=FG_DIM, fontsize=9, labelpad=8)
            ax_l.set_xticks(x)
            ax_l.set_xticklabels(days, rotation=30, ha="right",
                                 color=FG_DIM, fontsize=8)
            ax_l.tick_params(colors=FG_DIM, length=0)
            ax_l.legend(facecolor=BG_PANEL, edgecolor=BORDER,
                        labelcolor=FG_MAIN, fontsize=8.5, loc="upper left",
                        framealpha=0.7, ncol=4, frameon=True, borderpad=0.6)
            ax_l.grid(True, axis="y", alpha=0.18, color=BORDER, linestyle="--",
                      linewidth=0.6)
            ax_l.set_axisbelow(True)
            ax_l.margins(x=0.02, y=0.10)
        else:
            ax_l.text(0.5, 0.5, "No event data yet",
                      color=FG_DIM, ha="center", va="center",
                      transform=ax_l.transAxes, fontsize=11)
            ax_l.set_xticks([]); ax_l.set_yticks([])

        for spine in ax_l.spines.values():
            spine.set_color(BORDER); spine.set_linewidth(0.8)
        ax_l.spines["top"].set_visible(False)
        ax_l.spines["right"].set_visible(False)

        # ── Right: severity donut ──
        sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        sizes     = [sev_counts.get(k, 0) for k in sev_order]
        colors    = [sev_palette[k] for k in sev_order]
        if sum(sizes) == 0:
            ax_r.text(0.5, 0.5, "No severity data",
                      color=FG_DIM, ha="center", va="center",
                      transform=ax_r.transAxes, fontsize=9.5)
            ax_r.axis("off")
        else:
            wedges, _ = ax_r.pie(
                sizes, colors=colors, startangle=90,
                wedgeprops=dict(width=0.32, edgecolor=BG_PANEL, linewidth=2.0),
            )
            ax_r.text(0, 0.08, str(sum(sizes)),
                      color=FG_MAIN, ha="center", va="center",
                      fontsize=22, fontweight="bold")
            ax_r.text(0, -0.18, "events", color=FG_DIM,
                      ha="center", va="center", fontsize=8.5)
            ax_r.set_title("Severity Distribution", color=FG_MAIN,
                           fontsize=11, fontweight="bold", pad=12)
            # Custom legend with counts
            handles = [mpatches.Patch(color=c,
                       label=f"{k}  ·  {sev_counts.get(k,0)}")
                       for k, c in zip(sev_order, colors)]
            ax_r.legend(handles=handles, loc="center",
                        bbox_to_anchor=(0.5, -0.18), ncol=2,
                        facecolor=BG_PANEL, edgecolor=BORDER,
                        labelcolor=FG_MAIN, fontsize=8, framealpha=0.6)

        canvas = FigureCanvasTkAgg(fig, self.chart_area)
        canvas.draw()
        canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

    def _refresh_audit(self):
        for item in self.audit_tree.get_children():
            self.audit_tree.delete(item)
        for ts, username, action, detail in self.db.get_actions():
            self.audit_tree.insert("", tk.END, values=(
                ts[:19].replace("T", " ") if ts else "", username, action, detail or ""
            ))

    # ── DETAIL POPUP ──────────────────────────────────────────────────────
    def _detail_popup(self, event):
        w   = event.widget
        sel = w.selection()
        if not sel:
            return
        vals = w.item(sel[0], "values")

        # Resolve the event ID if the first column holds it; otherwise try to
        # locate a recent matching event by filename+timestamp from dashboard.
        event_id = None
        if vals and str(vals[0]).isdigit():
            event_id = int(vals[0])
        else:
            try:
                ts   = (vals[0] or "").strip()
                name = (vals[3] or "").strip()
                row = self.db.conn.execute(
                    "SELECT id FROM audit_events WHERE file_name=? "
                    "AND substr(timestamp,1,19)=substr(?,1,19) "
                    "ORDER BY id DESC LIMIT 1", (name, ts.replace(" ", "T"))
                ).fetchone()
                if row:
                    event_id = row[0]
            except Exception:
                pass

        pop = tk.Toplevel(self.root)
        pop.title("Event Detail")
        pop.configure(bg=BG_DARK)
        pop.geometry("900x620")

        txt = scrolledtext.ScrolledText(pop, bg=BG_DARK, fg=FG_MAIN,
                                         font=("Consolas", 9), relief=tk.FLAT,
                                         padx=16, pady=12)
        txt.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        # Color tags — used for line-level diff and confidence callouts
        txt.tag_configure("diff_add",    foreground="#3fb950")
        txt.tag_configure("diff_del",    foreground="#f85149")
        txt.tag_configure("diff_hdr",    foreground="#58a6ff", font=("Consolas", 9, "bold"))
        txt.tag_configure("section",     foreground="#58a6ff", font=("Consolas", 9, "bold"))
        txt.tag_configure("conf_high",   foreground="#3fb950", font=("Consolas", 9, "bold"))
        txt.tag_configure("conf_medium", foreground="#d29922", font=("Consolas", 9, "bold"))
        txt.tag_configure("conf_low",    foreground="#f85149", font=("Consolas", 9, "bold"))
        txt.tag_configure("meta_field",  foreground="#d29922")
        txt.insert(tk.END, "═" * 84 + "\n  AmniGuard — Event Detail\n" + "═" * 84 + "\n\n")

        if event_id is None:
            for i, v in enumerate(vals):
                txt.insert(tk.END, f"  Field {i:<3}: {v}\n")
            txt.config(state=tk.DISABLED)
            return

        row = self.db.get_event_full(event_id)
        if not row:
            txt.insert(tk.END, "  (event not found in DB)\n")
            txt.config(state=tk.DISABLED); return

        (id_, ts, etype, fpath, fname, fext, old_h, new_h, owner, pid,
         pname, cmd, sev, diff_sum, dl, al, mdiff, mj) = row

        def line(label, value):
            txt.insert(tk.END, f"  {label:<16}: {value}\n")

        # Parse persisted metadata once (used for severity reason, attribution,
        # and timestomp blocks).
        meta_parsed = {}
        if mj:
            try:
                meta_parsed = json.loads(mj)
            except Exception:
                meta_parsed = {}
        attr = meta_parsed.get("attribution") or {}
        sev_reason = meta_parsed.get("severity_reason") or ""

        line("Event ID", id_)
        line("Timestamp", ts)
        line("Type", etype)

        sev_icon = {"CRITICAL": "🔴", "HIGH": "🟠",
                    "MEDIUM": "🟡", "LOW": "🟢"}.get(sev, "•")
        sev_tag = {"CRITICAL": "conf_low",   # red
                   "HIGH":     "conf_medium",
                   "MEDIUM":   "section",
                   "LOW":      "conf_high"}.get(sev, "section")
        txt.insert(tk.END, f"  {'Severity':<16}: ")
        txt.insert(tk.END, f"{sev_icon} {sev}\n", sev_tag)
        if sev_reason:
            txt.insert(tk.END, f"  {'Reason':<16}: ")
            txt.insert(tk.END, f"{sev_reason}\n", sev_tag)

        line("File name", fname)
        line("Extension", fext or "-")
        line("Full path", fpath)
        line("Owner", owner or "-")
        line("Process", f"{pname or 'Unknown'}  (PID {pid or 'N/A'})")
        line("Command line", cmd or "-")
        line("Old SHA-256", old_h or "-")
        line("New SHA-256", new_h or "-")

        # Attribution summary with confidence band
        if attr.get("summary"):
            conf = (attr.get("confidence") or "").lower()
            tag  = f"conf_{conf}" if conf in ("high","medium","low") else "section"
            txt.insert(tk.END, f"\n  ─── Attribution ───\n", "section")
            txt.insert(tk.END, f"    {attr['summary']}\n", tag)

        # Metadata diff — explicit field-level rendering
        if mdiff:
            txt.insert(tk.END, "\n  ─── Metadata Changes ───\n", "section")
            try:
                parsed = json.loads(mdiff)
                if isinstance(parsed, dict) and parsed:
                    for k, pair in parsed.items():
                        ov = pair.get("old")
                        nv = pair.get("new")
                        ov_s = "(none)" if ov is None or ov == "" else repr(ov)
                        nv_s = "(none)" if nv is None or nv == "" else repr(nv)
                        txt.insert(tk.END, f"    • {k}: ", "meta_field")
                        txt.insert(tk.END, f"{ov_s}  →  {nv_s}\n")
                else:
                    txt.insert(tk.END, "    (no field-level changes recorded)\n")
            except Exception:
                txt.insert(tk.END, f"    {mdiff}\n")

        # Line diff — color-coded with line numbers
        if diff_sum:
            txt.insert(tk.END, f"\n  ─── Text Diff ─── ", "section")
            txt.insert(tk.END, f"{diff_sum}\n", "diff_hdr")
            if dl:
                txt.insert(tk.END, "    Deleted:\n", "diff_del")
                for ln in dl.splitlines()[:80]:
                    txt.insert(tk.END, f"      - {ln}\n", "diff_del")
            if al:
                txt.insert(tk.END, "    Added:\n", "diff_add")
                for ln in al.splitlines()[:80]:
                    txt.insert(tk.END, f"      + {ln}\n", "diff_add")

        # Attribution reasoning bullets + candidates
        if attr.get("reasons"):
            txt.insert(tk.END, "\n  ─── Attribution reasoning ───\n", "section")
            for r in attr["reasons"]:
                txt.insert(tk.END, f"    • {r}\n")
        if attr.get("candidates"):
            txt.insert(tk.END, "\n  ─── Candidate processes ───\n", "section")
            for c in attr["candidates"][:5]:
                txt.insert(tk.END,
                    f"    [{c.get('score')}]  PID {c.get('pid')}  "
                    f"{c.get('name')}\n        cmd: {c.get('cmdline') or '-'}\n")
        ts_c = meta_parsed.get("timestomp") or {}
        if ts_c.get("suspected"):
            txt.insert(tk.END, "\n  ─── Timestomp ───\n", "section")
            txt.insert(tk.END, f"    Indicator: {ts_c.get('indicator')}\n")
            txt.insert(tk.END, f"    mtime    : {ts_c.get('mtime')}\n")
            txt.insert(tk.END, f"    ctime    : {ts_c.get('ctime')}\n")

        txt.config(state=tk.DISABLED)

    # ── STATUS BAR (thread-safe) ──────────────────────────────────────────
    def _status(self, msg):
        ts = datetime.now().strftime("%H:%M:%S")
        text = f"  [{ts}]  {msg}"
        try:
            if threading.current_thread() is threading.main_thread():
                self.status.config(text=text)
            else:
                self.root.after(0, lambda: self.status.config(text=text))
        except Exception:
            pass

    # ── RUN ───────────────────────────────────────────────────────────────
    def run(self):
        self._refresh_stats()
        self._refresh_events()
        self._refresh_audit()
        self._refresh_chart()
        self.root.protocol("WM_DELETE_WINDOW", self._logout)
        self.root.mainloop()


# ══════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════
def main():
    db = Database()

    login = LoginWindow(db)
    user  = login.run()

    if not user:
        sys.exit(0)

    app = AmniGuardApp(db, user)
    app.run()


if __name__ == "__main__":
    main()