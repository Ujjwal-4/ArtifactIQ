"""Case storage: one folder per case, one SQLite database inside it.

Evidence is never copied or modified. The case database only stores the path
to each data source plus the index of files found inside it.
"""
from __future__ import annotations

import hashlib
import sqlite3
import threading
import time
from collections import defaultdict
from pathlib import Path

GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sources(
    id INTEGER PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, path TEXT NOT NULL,
    size INTEGER DEFAULT 0, sha256 TEXT, added_at INTEGER NOT NULL, status TEXT DEFAULT 'new');
CREATE TABLE IF NOT EXISTS files(
    id INTEGER PRIMARY KEY, source_id INTEGER NOT NULL, parent TEXT NOT NULL,
    name TEXT NOT NULL, path TEXT NOT NULL, is_dir INTEGER NOT NULL, size INTEGER DEFAULT 0,
    mtime INTEGER, atime INTEGER, ctime INTEGER, crtime INTEGER, deleted INTEGER DEFAULT 0,
    ext TEXT, fs_type TEXT, vol_offset INTEGER DEFAULT 0, inode INTEGER,
    md5 TEXT, sha256 TEXT);
CREATE INDEX IF NOT EXISTS ix_files_parent ON files(source_id, parent);
CREATE INDEX IF NOT EXISTS ix_files_deleted ON files(deleted);
CREATE INDEX IF NOT EXISTS ix_files_ext ON files(ext);
CREATE TABLE IF NOT EXISTS artifacts(
    id INTEGER PRIMARY KEY, source_id INTEGER NOT NULL, file_id INTEGER, module TEXT, category TEXT NOT NULL,
    type TEXT NOT NULL, ts INTEGER, title TEXT, details TEXT, mitre_id TEXT, mitre_name TEXT,
    tactic TEXT, confidence TEXT);
CREATE INDEX IF NOT EXISTS ix_art_cat ON artifacts(category);
CREATE INDEX IF NOT EXISTS ix_art_mitre ON artifacts(mitre_id);
CREATE INDEX IF NOT EXISTS ix_art_source_file ON artifacts(source_id, file_id);
CREATE TABLE IF NOT EXISTS parsed_files(
    source_id INTEGER NOT NULL, file_id INTEGER NOT NULL, signature TEXT NOT NULL,
    artifact_count INTEGER NOT NULL, PRIMARY KEY(source_id, file_id));
CREATE TABLE IF NOT EXISTS rule_runs(
    id INTEGER PRIMARY KEY, source_id INTEGER NOT NULL, engine TEXT NOT NULL, created TEXT NOT NULL,
    report TEXT NOT NULL, digest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS memory_runs(
    id INTEGER PRIMARY KEY, file_id INTEGER NOT NULL, image_sha256 TEXT NOT NULL,
    plugin TEXT NOT NULL, created TEXT NOT NULL, result_sha256 TEXT NOT NULL, result_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS branch_reviews(
    technique TEXT PRIMARY KEY, status TEXT NOT NULL, notes TEXT NOT NULL, evidence_key TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS custody(
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
    details TEXT, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL);
"""

FILE_COLS = ("source_id", "parent", "name", "path", "is_dir", "size", "mtime", "atime",
             "ctime", "crtime", "deleted", "ext", "fs_type", "vol_offset", "inode")


class CaseError(Exception):
    pass


def _entry_hash(prev: str, ts: int, actor: str, action: str, details: str) -> str:
    return hashlib.sha256(f"{prev}|{ts}|{actor}|{action}|{details}".encode()).hexdigest()


class Case:
    def __init__(self, folder: Path):
        self.folder = Path(folder)
        self.db_path = self.folder / "case.db"
        self._local = threading.local()
        self._log_lock = threading.Lock()

    # ---- lifecycle -------------------------------------------------
    @classmethod
    def create(cls, base_dir, name: str, examiner: str, notes: str = "") -> "Case":
        folder = Path(base_dir) / name
        if folder.exists() and any(folder.iterdir()):
            raise CaseError(f"'{folder}' already exists and is not empty.")
        folder.mkdir(parents=True, exist_ok=True)
        case = cls(folder)
        case.conn().executescript(SCHEMA)
        for k, v in (("name", name), ("examiner", examiner), ("notes", notes),
                     ("created_at", str(int(time.time())))):
            case.set_meta(k, v)
        case.log("Case created", f"name={name}; examiner={examiner}", actor=examiner)
        return case

    @classmethod
    def open(cls, folder) -> "Case":
        folder = Path(folder)
        if not (folder / "case.db").exists():
            raise CaseError("That folder does not contain a case (case.db not found).")
        case = cls(folder)
        case.conn().executescript(SCHEMA)
        case.log("Case opened", "")
        return case

    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "c", None)
        if c is None:
            c = sqlite3.connect(self.db_path, timeout=30)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            self._local.c = c
        return c

    def close_connection(self):
        connection = getattr(self._local, "c", None)
        if connection is not None:
            connection.close()
            del self._local.c

    # ---- meta ------------------------------------------------------
    def set_meta(self, key: str, value: str):
        c = self.conn()
        c.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (key, value))
        c.commit()

    def get_meta(self, key: str, default: str = "") -> str:
        r = self.conn().execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return r["value"] if r else default

    @property
    def name(self) -> str:
        return self.get_meta("name")

    @property
    def examiner(self) -> str:
        return self.get_meta("examiner")

    # ---- chain of custody -----------------------------------------
    def log(self, action: str, details: str = "", actor: str | None = None):
        actor = actor or self.examiner or "unknown"
        with self._log_lock:
            c = self.conn()
            row = c.execute("SELECT entry_hash FROM custody ORDER BY id DESC LIMIT 1").fetchone()
            prev = row["entry_hash"] if row else GENESIS
            ts = int(time.time())
            c.execute("INSERT INTO custody(ts,actor,action,details,prev_hash,entry_hash) VALUES(?,?,?,?,?,?)",
                      (ts, actor, action, details, prev, _entry_hash(prev, ts, actor, action, details)))
            c.commit()

    def verify_custody(self) -> tuple[bool, int | None, int]:
        """Internal consistency only. Use custody.compare for independent verification."""
        from .custody import scan
        return scan(self.conn().execute("SELECT * FROM custody ORDER BY id"))[:3]

    # ---- sources / files ------------------------------------------
    def add_source(self, kind: str, name: str, path: str, size: int = 0) -> int:
        c = self.conn()
        cur = c.execute("INSERT INTO sources(kind,name,path,size,added_at) VALUES(?,?,?,?,?)",
                        (kind, name, path, size, int(time.time())))
        c.commit()
        return cur.lastrowid

    def update_source(self, source_id: int, **fields):
        c = self.conn()
        statements = {
            "status": "UPDATE sources SET status=? WHERE id=?",
            "sha256": "UPDATE sources SET sha256=? WHERE id=?",
        }
        if not fields or fields.keys() - statements.keys():
            raise ValueError("Only source status and sha256 can be updated.")
        with c:
            for column, value in fields.items():
                c.execute(statements[column], (value, source_id))

    def get_source(self, source_id: int):
        return self.conn().execute("SELECT * FROM sources WHERE id=?", (source_id,)).fetchone()

    def list_sources(self):
        return self.conn().execute("SELECT * FROM sources ORDER BY id").fetchall()

    def insert_files(self, source_id: int, rows: list[dict]):
        c = self.conn()
        c.executemany(
            f"INSERT INTO files({','.join(FILE_COLS)}) VALUES({','.join('?' * len(FILE_COLS))})",
            [(source_id, *[r.get(k) for k in FILE_COLS[1:]]) for r in rows])
        c.commit()

    def clear_files(self, source_id: int):
        c = self.conn()
        c.execute("DELETE FROM files WHERE source_id=?", (source_id,))
        c.commit()

    def get_file(self, file_id: int):
        return self.conn().execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()

    def set_file_hashes(self, file_id: int, md5: str, sha256: str):
        c = self.conn()
        existing = self.get_file(file_id)
        if existing["sha256"] and existing["sha256"] != sha256:
            raise CaseError(f"SHA-256 mismatch for {existing['path']}. The recorded baseline has been retained.")
        c.execute("UPDATE files SET md5=?, sha256=? WHERE id=?", (md5, sha256, file_id))
        c.commit()

    ART_COLS = ("file_id", "module", "category", "type", "ts", "title", "details",
                "mitre_id", "mitre_name", "tactic", "confidence")

    def insert_artifacts(self, source_id: int, rows: list[dict]):
        if not rows:
            return
        c = self.conn()
        c.executemany(
            f"INSERT INTO artifacts(source_id,{','.join(self.ART_COLS)}) VALUES(?,{','.join('?' * len(self.ART_COLS))})",
            [(source_id, *[r.get(k) for k in self.ART_COLS]) for r in rows])
        c.commit()

    def clear_artifacts(self, source_id: int):
        c = self.conn()
        c.execute("DELETE FROM artifacts WHERE source_id=?", (source_id,))
        c.commit()

    def cached_files(self, source_id):
        return {r["file_id"]: (r["signature"], r["artifact_count"]) for r in self.rows(
            """SELECT p.* FROM parsed_files p WHERE source_id=? AND artifact_count=(
               SELECT COUNT(*) FROM artifacts a WHERE a.source_id=p.source_id AND a.file_id=p.file_id)""",
            (source_id,))}

    def replace_artifacts(self, source_id, rows, reused=None, parsed=None):
        """Preserve record references across reruns and retire IDs of removed records."""
        db = self.conn()
        columns = ",".join(self.ART_COLS)
        with db:
            db.execute("BEGIN IMMEDIATE")
            # Stage verified hits first so their rows and IDs stay untouched.
            def save(entries):
                db.executemany("INSERT INTO parsed_files VALUES(?,?,?,?)",
                               ((source_id, key, *value) for key, value in (entries or {}).items()))
            db.execute("DELETE FROM parsed_files WHERE source_id=?", (source_id,))
            save(reused)
            changed = """source_id=? AND (file_id IS NULL OR file_id NOT IN
                         (SELECT file_id FROM parsed_files WHERE source_id=?))"""
            params = (source_id, source_id)
            previous = defaultdict(list)
            for r in db.execute(f"SELECT id,{columns} FROM artifacts WHERE {changed} ORDER BY id DESC", params):
                previous[tuple(r)[1:]].append(r["id"])
            high = max(int(self.get_meta("artifact_high_water", "0")), self.scalar("SELECT MAX(id) FROM artifacts") or 0)
            db.execute(f"DELETE FROM artifacts WHERE {changed}", params)
            save(parsed)
            def records():
                nonlocal high
                for row in rows:
                    values = tuple(row.get(k) for k in self.ART_COLS)
                    if previous[values]:
                        key = previous[values].pop()
                    else:
                        high += 1
                        key = high
                    yield (key, source_id, *values)
            marks = ",".join("?" for _ in range(len(self.ART_COLS) + 2))
            db.executemany(f"INSERT INTO artifacts(id,source_id,{columns}) VALUES({marks})", records())
            db.execute("INSERT OR REPLACE INTO meta VALUES('artifact_high_water',?)", (str(high),))

    def get_artifact(self, artifact_id: int):
        return self.conn().execute(
            "SELECT a.*, f.path AS file_path FROM artifacts a LEFT JOIN files f ON f.id=a.file_id WHERE a.id=?",
            (artifact_id,)).fetchone()

    def rows(self, sql: str, params=()):
        return self.conn().execute(sql, params).fetchall()

    def scalar(self, sql: str, params=()):
        r = self.conn().execute(sql, params).fetchone()
        return r[0] if r else None
