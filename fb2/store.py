"""Shared state: a SQLite store plus the task queue.

The paper (§4) runs Redis as a message queue and MongoDB for state, and a
separate Analyzer Server for RPC. Those are deployment choices, not mechanisms.
This module keeps the same seams — ``enqueue``/``claim``/``complete`` for work
distribution, one shared database for SPs and reports — in a single process using
SQLite, so a reproduction runs on a laptop and a test can assert on state.

Swapping in Redis/Mongo means reimplementing this module; nothing else changes.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from typing import Any, Dict, Iterable, List, Optional

from .models import (
    CallGraph,
    Direction,
    FunctionInfo,
    PoV,
    SuspiciousPoint,
    VulnerabilityReport,
    WorkerResult,
    WorkerSpec,
    new_id,
    now,
)

SCHEMA = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS tasks (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    payload     TEXT NOT NULL,
    priority    INTEGER NOT NULL DEFAULT 100,
    state       TEXT NOT NULL DEFAULT 'pending',   -- pending|running|done|failed
    worker      TEXT DEFAULT '',
    result      TEXT DEFAULT '',
    error       TEXT DEFAULT '',
    created_at  REAL NOT NULL,
    claimed_at  REAL,
    finished_at REAL
);
CREATE INDEX IF NOT EXISTS idx_tasks_state ON tasks(state, priority, created_at);

CREATE TABLE IF NOT EXISTS workers (
    id          TEXT PRIMARY KEY,
    spec        TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'queued',
    result      TEXT DEFAULT '',
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS directions (
    id          TEXT PRIMARY KEY,
    worker_id   TEXT NOT NULL,
    payload     TEXT NOT NULL,
    created_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dir_worker ON directions(worker_id);

CREATE TABLE IF NOT EXISTS sps (
    id          TEXT PRIMARY KEY,
    worker_id   TEXT NOT NULL,
    dedup_key   TEXT NOT NULL,
    function    TEXT NOT NULL,
    verdict     TEXT NOT NULL DEFAULT 'pending',
    state       TEXT NOT NULL,          -- created|verified|poc|confirmed|refuted
    payload     TEXT NOT NULL,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sps_worker ON sps(worker_id, state);
CREATE INDEX IF NOT EXISTS idx_sps_dedup ON sps(dedup_key);

CREATE TABLE IF NOT EXISTS analyzed (
    worker_id   TEXT NOT NULL,
    function    TEXT NOT NULL,
    direction   TEXT DEFAULT '',
    pool        TEXT DEFAULT 'core',
    analyzed_at REAL NOT NULL,
    PRIMARY KEY (worker_id, function)
);

CREATE TABLE IF NOT EXISTS pocs (
    id          TEXT PRIMARY KEY,
    sp_id       TEXT NOT NULL,
    worker_id   TEXT NOT NULL,
    success     INTEGER NOT NULL DEFAULT 0,
    payload     TEXT NOT NULL,
    created_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pocs_sp ON pocs(sp_id);

CREATE TABLE IF NOT EXISTS reports (
    id          TEXT PRIMARY KEY,
    worker_id   TEXT NOT NULL,
    sp_id       TEXT NOT NULL,
    payload     TEXT NOT NULL,
    created_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    worker_id   TEXT DEFAULT '',
    kind        TEXT NOT NULL,
    message     TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS kv (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);
"""


class Store:
    """Thread-safe SQLite-backed state store."""

    def __init__(self, path: Optional[str] = None):
        self.path = path or os.environ.get("FB2_DB") or ":memory:"
        # A shared-cache memory database is process-global: two Store instances
        # would see each other's rows, which silently mixes the results of two
        # projects evaluated in the same process. Give each instance its own.
        self._dsn = (
            f"file:fb2-{uuid.uuid4().hex}?mode=memory&cache=shared"
            if self.path == ":memory:"
            else self.path
        )
        self._local = threading.local()
        self._write_lock = threading.RLock()
        self._init_schema()

    # -- connection handling ------------------------------------------------
    @property
    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(
                self._dsn,
                uri=self.path == ":memory:",
                timeout=30.0,
                check_same_thread=False,
            )
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA foreign_keys=ON")
            self._local.conn = c
        return c

    def _init_schema(self) -> None:
        conn = self.conn
        with self._write_lock:
            conn.executescript(SCHEMA)
            conn.commit()

    @contextmanager
    def tx(self):
        conn = self.conn
        with self._write_lock:
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    def close(self) -> None:
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None

    # -- events -------------------------------------------------------------
    def log(self, kind: str, message: str = "", worker_id: str = "") -> None:
        with self.tx() as conn:
            conn.execute(
                "INSERT INTO events(ts, worker_id, kind, message) VALUES (?,?,?,?)",
                (now(), worker_id, kind, message),
            )

    def events(self, limit: int = 200) -> List[Dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM events ORDER BY seq DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in reversed(rows)]

    def counts(self) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for table in ("tasks", "sps", "pocs", "reports", "directions"):
            out[table] = self.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        out["confirmed"] = self.conn.execute(
            "SELECT COUNT(*) FROM sps WHERE state='confirmed'"
        ).fetchone()[0]
        return out

    # -- task queue ---------------------------------------------------------
    def enqueue(
        self, kind: str, payload: Dict[str, Any], priority: int = 100, task_id: str = ""
    ) -> str:
        tid = task_id or new_id("task")
        with self.tx() as conn:
            conn.execute(
                "INSERT INTO tasks(id, kind, payload, priority, created_at) VALUES (?,?,?,?,?)",
                (tid, kind, json.dumps(payload, sort_keys=True), priority, now()),
            )
        return tid

    def claim(self, worker: str) -> Optional[Dict[str, Any]]:
        """Atomically take the highest-priority pending task."""
        with self.tx() as conn:
            row = conn.execute(
                "SELECT id, kind, payload FROM tasks WHERE state='pending' "
                "ORDER BY priority ASC, created_at ASC LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            cur = conn.execute(
                "UPDATE tasks SET state='running', worker=?, claimed_at=? "
                "WHERE id=? AND state='pending'",
                (worker, now(), row["id"]),
            )
            if cur.rowcount != 1:
                return None
            return {
                "id": row["id"],
                "kind": row["kind"],
                "payload": json.loads(row["payload"]),
            }

    def complete(
        self, task_id: str, result: Optional[Dict[str, Any]] = None, error: str = ""
    ) -> None:
        with self.tx() as conn:
            conn.execute(
                "UPDATE tasks SET state=?, result=?, error=?, finished_at=? WHERE id=?",
                (
                    "failed" if error else "done",
                    json.dumps(result or {}),
                    error,
                    now(),
                    task_id,
                ),
            )

    def pending_tasks(self) -> int:
        return self.conn.execute(
            "SELECT COUNT(*) FROM tasks WHERE state IN ('pending','running')"
        ).fetchone()[0]

    def task_states(self) -> Dict[str, int]:
        rows = self.conn.execute(
            "SELECT state, COUNT(*) AS n FROM tasks GROUP BY state"
        ).fetchall()
        return {r["state"]: r["n"] for r in rows}

    # -- workers ------------------------------------------------------------
    def put_worker(self, spec: WorkerSpec) -> None:
        with self.tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO workers(id, spec, state, created_at, updated_at) "
                "VALUES (?,?,?,?,?)",
                (spec.id, spec.to_json(), "queued", now(), now()),
            )

    def set_worker_state(
        self, worker_id: str, state: str, result: Optional[WorkerResult] = None
    ) -> None:
        with self.tx() as conn:
            conn.execute(
                "UPDATE workers SET state=?, result=?, updated_at=? WHERE id=?",
                (state, result.to_json() if result else "", now(), worker_id),
            )

    def list_workers(self) -> List[Dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM workers ORDER BY id").fetchall()
        return [
            {
                "id": r["id"],
                "spec": json.loads(r["spec"]),
                "state": r["state"],
                "result": json.loads(r["result"]) if r["result"] else None,
            }
            for r in rows
        ]

    # -- call graph ---------------------------------------------------------
    def save_callgraph(self, project: str, cg: CallGraph) -> None:
        with self.tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO kv(k, v) VALUES (?,?)",
                (f"callgraph:{project}", cg.to_json()),
            )

    def load_callgraph(self, project: str) -> Optional[CallGraph]:
        row = self.conn.execute(
            "SELECT v FROM kv WHERE k=?", (f"callgraph:{project}",)
        ).fetchone()
        if not row:
            return None
        raw = json.loads(row["v"])
        cg = CallGraph(
            functions={
                k: FunctionInfo.from_dict(v) for k, v in raw["functions"].items()
            },
            edges=raw["edges"],
            reverse_edges=raw["reverse_edges"],
            entry_points=raw["entry_points"],
            fuzzers=raw["fuzzers"],
        )
        return cg

    def set_meta(self, key: str, value: Any) -> None:
        with self.tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO kv(k, v) VALUES (?,?)",
                (key, json.dumps(value, sort_keys=True)),
            )

    def get_meta(self, key: str, default: Any = None) -> Any:
        row = self.conn.execute("SELECT v FROM kv WHERE k=?", (key,)).fetchone()
        return json.loads(row["v"]) if row else default

    # -- directions ---------------------------------------------------------
    def save_direction(self, direction: Direction) -> None:
        with self.tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO directions(id, worker_id, payload, created_at) "
                "VALUES (?,?,?,?)",
                (direction.id, direction.worker_id, direction.to_json(), now()),
            )

    def list_directions(self, worker_id: str) -> List[Direction]:
        rows = self.conn.execute(
            "SELECT payload FROM directions WHERE worker_id=? ORDER BY created_at",
            (worker_id,),
        ).fetchall()
        return [Direction.from_dict(json.loads(r["payload"])) for r in rows]

    # -- suspicious points --------------------------------------------------
    def save_sp(self, sp: SuspiciousPoint) -> None:
        state = (
            "confirmed"
            if sp.is_real
            else (
                "poc"
                if sp.poc_attempted_by
                else ("verified" if sp.is_verified else "created")
            )
        )
        with self.tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO sps"
                "(id, worker_id, dedup_key, function, verdict, state, payload, created_at, updated_at)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    sp.id,
                    sp.worker_id,
                    sp.identity(),
                    sp.function,
                    sp.verdict,
                    state,
                    sp.to_json(),
                    sp.created_at,
                    sp.updated_at,
                ),
            )

    def get_sp(self, sp_id: str) -> Optional[SuspiciousPoint]:
        row = self.conn.execute(
            "SELECT payload FROM sps WHERE id=?", (sp_id,)
        ).fetchone()
        return SuspiciousPoint.from_dict(json.loads(row["payload"])) if row else None

    def list_sps(
        self,
        worker_id: Optional[str] = None,
        verdict: Optional[str] = None,
        limit: int = 10000,
    ) -> List[SuspiciousPoint]:
        sql = "SELECT payload FROM sps WHERE 1=1"
        args: List[Any] = []
        if worker_id:
            sql += " AND worker_id=?"
            args.append(worker_id)
        if verdict:
            sql += " AND verdict=?"
            args.append(verdict)
        sql += " ORDER BY created_at ASC LIMIT ?"
        args.append(limit)
        rows = self.conn.execute(sql, args).fetchall()
        return [SuspiciousPoint.from_dict(json.loads(r["payload"])) for r in rows]

    def find_duplicate_candidates(
        self, worker_id: str, function: str, limit: int = 40
    ) -> List[SuspiciousPoint]:
        """§3.4.3: the Deduplicator compares against SPs on the same function."""
        rows = self.conn.execute(
            "SELECT payload FROM sps WHERE worker_id=? AND function=? "
            "ORDER BY created_at ASC LIMIT ?",
            (worker_id, function, limit),
        ).fetchall()
        return [SuspiciousPoint.from_dict(json.loads(r["payload"])) for r in rows]

    def mark_analyzed(
        self, worker_id: str, function: str, direction_id: str, pool: str
    ) -> None:
        with self.tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO analyzed(worker_id, function, direction, pool, analyzed_at)"
                " VALUES (?,?,?,?,?)",
                (worker_id, function, direction_id, pool, now()),
            )

    def analyzed_functions(self, worker_id: str) -> Dict[str, Dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT function, direction, pool, analyzed_at FROM analyzed WHERE worker_id=?",
            (worker_id,),
        ).fetchall()
        return {
            r["function"]: {
                "direction": r["direction"],
                "pool": r["pool"],
                "analyzed_at": r["analyzed_at"],
            }
            for r in rows
        }

    # -- pocs / reports -----------------------------------------------------
    def save_pov(self, pov: PoV) -> None:
        with self.tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO pocs(id, sp_id, worker_id, success, payload, created_at)"
                " VALUES (?,?,?,?,?,?)",
                (
                    pov.id,
                    pov.sp_id,
                    pov.worker_id or f"{pov.fuzzer}::{pov.sanitizer}",
                    1 if pov.success else 0,
                    pov.to_json(),
                    pov.created_at,
                ),
            )

    def save_report(self, report: VulnerabilityReport, worker_id: str) -> None:
        with self.tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO reports(id, worker_id, sp_id, payload, created_at)"
                " VALUES (?,?,?,?,?)",
                (report.id, worker_id, report.sp_id, report.to_json(), now()),
            )

    def list_reports(self, worker_id: Optional[str] = None) -> List[VulnerabilityReport]:
        sql = "SELECT payload FROM reports"
        args: List[Any] = []
        if worker_id:
            sql += " WHERE worker_id=?"
            args.append(worker_id)
        sql += " ORDER BY created_at"
        rows = self.conn.execute(sql, args).fetchall()
        return [VulnerabilityReport.from_dict(json.loads(r["payload"])) for r in rows]

    def poc_by_id(self, pov_id: str) -> Optional[PoV]:
        row = self.conn.execute("SELECT payload FROM pocs WHERE id=?", (pov_id,)).fetchone()
        return PoV.from_dict(json.loads(row["payload"])) if row else None
