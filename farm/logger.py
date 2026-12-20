import os
import sys
import threading
import time
from datetime import datetime

MAX_DB_LOGS = 5000
LEVELS = ("debug", "info", "success", "warn", "error")


class FarmLogger:
    def __init__(self, db, log_path, echo=True):
        self.db = db
        self.log_path = log_path
        self.echo = echo
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
        self._counter = 0

    def log(self, level, message, source="farm", run_id=None, job_id=None):
        level = level if level in LEVELS else "info"
        now = time.time()
        message = str(message)
        try:
            self.db.execute(
                "INSERT INTO logs(ts, level, source, run_id, job_id, message) VALUES(?,?,?,?,?,?)",
                (now, level, source or "farm", run_id, job_id, message),
            )
            self._counter += 1
            if self._counter % 200 == 0:
                self.db.execute(
                    "DELETE FROM logs WHERE id <= (SELECT COALESCE(MAX(id),0) FROM logs) - ?",
                    (MAX_DB_LOGS,),
                )
        except Exception:
            pass
        stamp = datetime.fromtimestamp(now).strftime("%H:%M:%S")
        line = f"{stamp} [{level.upper():7}] {message}\n"
        with self._lock:
            try:
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(line)
            except Exception:
                pass
            if self.echo:
                try:
                    sys.stdout.write(line)
                    sys.stdout.flush()
                except Exception:
                    pass

    def debug(self, msg, **kw):
        self.log("debug", msg, **kw)

    def info(self, msg, **kw):
        self.log("info", msg, **kw)

    def success(self, msg, **kw):
        self.log("success", msg, **kw)

    def warn(self, msg, **kw):
        self.log("warn", msg, **kw)

    def error(self, msg, **kw):
        self.log("error", msg, **kw)
