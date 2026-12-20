import os
import shutil
import threading
import time
from pathlib import Path

from .db import Database
from .exploits import ensure_builtins, exploit_public
from .flags import STATUS_LABELS, FlagManager, FlagSubmitter
from .logger import FarmLogger
from .runner import STATUS_LABELS as JOB_STATUS_LABELS, Runner
from .sandbox import Sandbox
from .settings import Settings

TOOL_NAMES = ("nmap", "sqlmap", "nikto", "nuclei", "ffuf", "dalfox")


class Farm:
    def __init__(self, data_dir=None, project_root=None, echo_logs=True):
        self.project_root = Path(project_root or Path(__file__).resolve().parent.parent).resolve()
        if data_dir is None:
            data_dir = os.environ.get("PWNLOOP_DATA") or (self.project_root / "data")
        self.data_dir = Path(data_dir).resolve()
        for sub in ("", "logs", "jobs", "runs"):
            (self.data_dir / sub).mkdir(parents=True, exist_ok=True)

        self.db = Database(str(self.data_dir / "farm.db"))
        self.logger = FarmLogger(self.db, str(self.data_dir / "logs" / "farm.log"), echo=echo_logs)
        self.settings = Settings(self.db, self.logger)
        self.flags = FlagManager(self.db, self.settings, self.logger)
        self.submitter = FlagSubmitter(self.flags, self.logger)
        self._shutdown_lock = threading.Lock()
        self._closed = False
        self.flags.submitter = self.submitter
        self.sandbox = Sandbox(self.settings, self.logger, self.project_root)
        self.runner = Runner(self.db, self.settings, self.logger, self.sandbox,
                             self.flags, str(self.data_dir), str(self.project_root))
        ensure_builtins(self.db, self.logger)
        self.runner.recover()
        self.runner.ensure_workers()
        self.submitter.start()
        self.logger.info(f"PwnLoop запущен. Каталог данных: {self.data_dir}", source="farm")

    def shutdown(self):
        with self._shutdown_lock:
            if self._closed:
                return
            self.submitter.stop()
            self.runner.shutdown()
            self.submitter.join()
            self.db.close()
            self._closed = True

    def tool_status(self):
        mode = self.settings.section("isolation")["mode"]
        status = {name: (shutil.which(name) is not None) for name in TOOL_NAMES}
        status["docker"] = shutil.which("docker") is not None
        status["_mode"] = mode
        return status

    def runs_with_counts(self, limit=20):
        return self.db.query(
            """
            SELECT r.*,
              (SELECT COUNT(*) FROM jobs j WHERE j.run_id = r.id) AS jobs_total,
              (SELECT COUNT(*) FROM jobs j WHERE j.run_id = r.id AND j.status = 'done') AS jobs_done,
              (SELECT COUNT(*) FROM jobs j WHERE j.run_id = r.id AND j.status IN ('queued','running')) AS jobs_pending,
              (SELECT COUNT(*) FROM jobs j WHERE j.run_id = r.id AND j.status IN ('failed','timeout')) AS jobs_failed,
              (SELECT COUNT(*) FROM flags f WHERE f.run_id = r.id) AS flags_count
            FROM runs r ORDER BY r.id DESC LIMIT ?
            """,
            (int(limit),),
        )

    def run_detail(self, run_id):
        run = self.db.query_one("SELECT * FROM runs WHERE id=?", (run_id,))
        if not run:
            return None
        jobs = self.db.query("SELECT * FROM jobs WHERE run_id=? ORDER BY id", (run_id,))
        run["jobs"] = jobs
        run["pages_count"] = self.db.scalar("SELECT COUNT(*) FROM pages WHERE run_id=?", (run_id,))
        run["flags_count"] = self.db.scalar("SELECT COUNT(*) FROM flags WHERE run_id=?", (run_id,))
        for j in jobs:
            j["status_label"] = JOB_STATUS_LABELS.get(j["status"], j["status"])
        return run

    def exploits_list(self):
        rows = self.db.query("SELECT * FROM exploits ORDER BY kind DESC, id")
        return [exploit_public(r, self.sandbox) for r in rows]

    def flags_list(self, status=None, search=None, limit=500):
        sql = "SELECT * FROM flags"
        where, params = [], []
        if status:
            where.append("status=?")
            params.append(status)
        if search:
            where.append("value LIKE ?")
            params.append(f"%{search}%")
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(int(limit))
        rows = self.db.query(sql, params)
        for r in rows:
            r["status_label"] = STATUS_LABELS.get(r["status"], r["status"])
        return rows

    def flags_history(self, limit=200):
        rows = self.db.query("SELECT * FROM flag_history ORDER BY id DESC LIMIT ?", (int(limit),))
        return rows

    def logs_list(self, after_id=0, run_id=None, level=None, limit=300, tail=False):
        where, params = [], []
        if not tail:
            where.append("id > ?")
            params.append(int(after_id or 0))
        if run_id:
            where.append("run_id=?")
            params.append(int(run_id))
        if level:
            where.append("level=?")
            params.append(level)
        where_sql = (" WHERE " + " AND ".join(where)) if where else ""
        params.append(int(limit))
        if tail:
            sql = f"SELECT * FROM (SELECT * FROM logs{where_sql} ORDER BY id DESC LIMIT ?) ORDER BY id ASC"
        else:
            sql = f"SELECT * FROM logs{where_sql} ORDER BY id ASC LIMIT ?"
        return self.db.query(sql, params)

    def pages_list(self, run_id=None, limit=2000):
        if run_id is None:
            last = self.db.query_one("SELECT id FROM runs ORDER BY id DESC LIMIT 1")
            run_id = last["id"] if last else None
        if run_id is None:
            return []
        return self.db.query("SELECT * FROM pages WHERE run_id=? ORDER BY depth, id LIMIT ?",
                             (int(run_id), int(limit)))

    def jobs_list(self, run_id=None, status=None, limit=300):
        where, params = [], []
        if run_id:
            where.append("j.run_id=?")
            params.append(int(run_id))
        if status:
            where.append("j.status=?")
            params.append(status)
        sql = ("SELECT j.id, j.run_id, j.exploit_id, j.exploit_name, j.tool, j.target, j.kind, "
               "j.timeout, j.status, j.exit_code, j.duration, j.flags_found, j.error, "
               "j.created_at, j.started_at, j.finished_at, r.target_url "
               "FROM jobs j LEFT JOIN runs r ON r.id = j.run_id "
               + ("WHERE " + " AND ".join(where) + " " if where else "")
               + "ORDER BY j.id DESC LIMIT ?")
        params.append(int(limit))
        rows = self.db.query(sql, params)
        for r in rows:
            r["status_label"] = JOB_STATUS_LABELS.get(r["status"], r["status"])
        return rows

    def overview(self):
        s = self.settings.get()
        runs = self.runs_with_counts(15)
        for r in runs:
            r["options"] = _safe_json(r.get("options"), {})
        active_jobs = self.jobs_list(status="running", limit=15) + self.jobs_list(status="queued", limit=15)
        active_jobs.sort(key=lambda j: j["id"])
        active_jobs = active_jobs[:20]
        recent_jobs = self.db.query(
            "SELECT j.id, j.run_id, j.exploit_name, j.tool, j.target, j.status, j.duration, j.flags_found, j.error, j.finished_at "
            "FROM jobs j WHERE j.status NOT IN ('queued','running') ORDER BY j.finished_at DESC LIMIT 12")
        for j in recent_jobs:
            j["status_label"] = JOB_STATUS_LABELS.get(j["status"], j["status"])
        recent_flags = self.flags_list(limit=8)
        jobs_by_status = {r["status"]: r["c"] for r in self.db.query("SELECT status, COUNT(*) c FROM jobs GROUP BY status")}
        stats = {
            "runs_total": self.db.scalar("SELECT COUNT(*) FROM runs"),
            "runs_active": self.db.scalar("SELECT COUNT(*) FROM runs WHERE status='running'"),
            "pages_total": self.db.scalar("SELECT COUNT(*) FROM pages"),
            "flags_total": self.db.scalar("SELECT COUNT(*) FROM flags"),
            "flags_by_status": self.flags.stats_by_status(),
            "jobs_total": self.db.scalar("SELECT COUNT(*) FROM jobs"),
            "jobs_by_status": jobs_by_status,
            "submit_queue": self.submitter.pending(),
        }
        return {
            "time": time.time(),
            "competition": s["competition"],
            "stats": stats,
            "runs": runs,
            "current_run": runs[0] if runs else None,
            "active_jobs": active_jobs,
            "recent_jobs": recent_jobs,
            "recent_flags": recent_flags,
            "recent_logs": self.logs_list(tail=True, limit=14),
            "tools": self.tool_status(),
            "workers": {"count": self.runner.worker_count(), "queue": self.runner.queue_size()},
            "isolation_mode": s["isolation"]["mode"],
            "submit": {
                "enabled": s["flags"]["submit_enabled"],
                "dry_run": s["flags"]["submit_dry_run"],
                "url": s["flags"]["submit_url"],
                "queue": self.submitter.pending(),
            },
        }


def _safe_json(text, default):
    import json
    try:
        return json.loads(text) if text else default
    except (TypeError, ValueError):
        return default
