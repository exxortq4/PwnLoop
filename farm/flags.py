import hashlib
import json
import queue
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

STATUS_LABELS = {
    "new": "новый",
    "queued": "в очереди",
    "submitting": "отправляется",
    "accepted": "принят",
    "rejected": "отклонён",
    "error": "ошибка",
    "dry_run": "dry-run",
}

HISTORY_ACTIONS = {
    "found": "найден",
    "queued": "в очереди",
    "dry_run": "dry-run",
    "accepted": "принят",
    "rejected": "отклонён",
    "submit_error": "ошибка отправки",
}


def _clean(text, limit=300):
    text = re.sub(r"\s+", " ", text or "").strip()
    return text[:limit]


class FlagManager:
    def __init__(self, db, settings, logger):
        self.db = db
        self.settings = settings
        self.logger = logger
        self.submitter = None
        self.closing = threading.Event()
        self._ingest_lock = threading.Lock()

    def extract(self, text):
        if not text:
            return []
        patterns = self.settings.flag_patterns()
        spans = []
        for rx in patterns:
            for m in rx.finditer(text):
                val = m.group(0).strip()
                if val:
                    spans.append((m.start(), m.end(), val))
        spans.sort(key=lambda x: (x[0], -(x[1] - x[0])))
        result, last_end, seen = [], -1, set()
        for start, end, val in spans:
            if start < last_end:
                continue
            last_end = end
            if val not in seen:
                seen.add(val)
                result.append(val)
        return result

    def history(self, flag_id, flag_value, action, detail=""):
        self.db.execute(
            "INSERT INTO flag_history(flag_id, flag_value, action, detail, created_at) VALUES(?,?,?,?,?)",
            (flag_id, flag_value, action, detail or "", time.time()),
        )

    def process_text(self, text, run_id=None, job_id=None, exploit_name="", source_url=""):
        new_flags = []
        for value in self.extract(text):
            _fid, created = self.ingest(value, run_id=run_id, job_id=job_id,
                                         exploit_name=exploit_name, source_url=source_url)
            if created:
                new_flags.append(value)
        return new_flags

    def ingest(self, value, run_id=None, job_id=None, exploit_name="", source_url=""):
        value = (value or "").strip()
        if not value:
            return None, False
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
        now = time.time()
        flag_id, created = None, False
        with self._ingest_lock:
            existing = self.db.query_one("SELECT id FROM flags WHERE hash=?", (digest,))
            if existing:
                self.db.execute("UPDATE flags SET last_seen=?, hits=hits+1 WHERE id=?", (now, existing["id"]))
                return existing["id"], False
            flag_id = self.db.execute(
                "INSERT INTO flags(value, hash, status, first_seen, last_seen, run_id, job_id, exploit_name, source_url) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (value, digest, "new", now, now, run_id, job_id, exploit_name or "", source_url or ""),
            )
            self.history(flag_id, value, "found", f"{exploit_name or 'farm'} @ {source_url or '-'}")
            created = True
        if created:
            where = f" @ {source_url}" if source_url else ""
            self.logger.success(f"Флаг найден: {value} ({exploit_name or 'farm'}{where})",
                                source="flags", run_id=run_id, job_id=job_id)
            self._maybe_auto_submit(flag_id, value, run_id)
        return flag_id, created

    def _maybe_auto_submit(self, flag_id, value, run_id=None):
        cfg = self.settings.section("flags")
        if not cfg["submit_enabled"] or self.submitter is None:
            return
        if not cfg["submit_url"]:
            self.logger.warn("Автоотправка включена, но URL отправки не настроен", source="flags", run_id=run_id)
            return
        self.db.execute("UPDATE flags SET status='queued' WHERE id=?", (flag_id,))
        self.history(flag_id, value, "queued", "автоотправка")
        self.submitter.enqueue(flag_id, manual=False, force=False)

    def submit_flag(self, flag_id, manual=False, force=False):
        flag = self.db.query_one("SELECT * FROM flags WHERE id=?", (flag_id,))
        if not flag:
            return {"ok": False, "error": "флаг не найден"}
        cfg = self.settings.section("flags")
        value = flag["value"]
        now = time.time()

        if not cfg["submit_url"]:
            self.db.execute(
                "UPDATE flags SET status='error', submit_attempts=submit_attempts+1, last_submit_at=?, submit_response=? WHERE id=?",
                (now, "URL отправки не настроен", flag_id),
            )
            self.history(flag_id, value, "submit_error", "URL отправки не настроен")
            self.logger.warn(f"Отправка флага {value} невозможна: не настроен submit_url", source="flags")
            return {"ok": False, "error": "URL отправки не настроен"}

        if cfg["submit_dry_run"] and force is not True:
            note = "dry-run: запрос не отправлялся"
            self.db.execute(
                "UPDATE flags SET status='dry_run', submit_attempts=submit_attempts+1, last_submit_at=?, submit_response=? WHERE id=?",
                (now, note, flag_id),
            )
            self.history(flag_id, value, "dry_run", "автоотправка" if not manual else "ручная проверка")
            self.logger.info(f"[dry-run] Флаг {value} не отправлен (режим проверки)", source="flags")
            return {"ok": True, "status": "dry_run", "detail": note}

        self.db.execute("UPDATE flags SET status='submitting' WHERE id=?", (flag_id,))
        accepted, rejected, detail, last_err = self._do_request(cfg, value)
        now = time.time()

        if accepted:
            status, action, level = "accepted", "accepted", "success"
            msg = f"Флаг принят: {value}"
        elif rejected:
            status, action, level = "rejected", "rejected", "warn"
            msg = f"Флаг отклонён: {value} — {detail}"
        else:
            status, action, level = "error", "submit_error", "error"
            detail = last_err or detail or "неизвестная ошибка"
            msg = f"Ошибка отправки флага {value}: {detail}"

        self.db.execute(
            "UPDATE flags SET status=?, submit_attempts=submit_attempts+1, last_submit_at=?, submit_response=? WHERE id=?",
            (status, now, _clean(detail, 500), flag_id),
        )
        self.history(flag_id, value, action, ("[вручную] " if manual else "") + _clean(detail, 500))
        self.logger.log(level, msg, source="flags")
        return {"ok": accepted, "status": status, "detail": detail}

    def _do_request(self, cfg, value):
        field = cfg["submit_field"] or "flag"
        method = cfg["submit_method"].upper()
        fmt = cfg["submit_format"]
        url = cfg["submit_url"]
        headers = {"User-Agent": "PwnLoop/1.0", "Accept": "*/*"}
        body = None

        if method == "GET" or fmt == "query":
            sep = "&" if "?" in url else "?"
            url = url + sep + urllib.parse.urlencode({field: value})
            method = "GET"
        elif fmt == "json":
            body = json.dumps({field: value}).encode("utf-8")
            headers["Content-Type"] = "application/json"
        else:
            body = urllib.parse.urlencode({field: value}).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if cfg["auth_header"] and cfg["auth_value"]:
            headers[cfg["auth_header"]] = cfg["auth_value"]

        success_re = None
        if cfg["success_regex"]:
            try:
                success_re = re.compile(cfg["success_regex"])
            except re.error:
                success_re = None

        ctx = None
        if not cfg["verify_ssl"]:
            ctx = ssl._create_unverified_context()

        retries = max(0, int(cfg["submit_retries"]))
        last_err, detail = "", ""
        for attempt in range(retries + 1):
            if self.closing.is_set():
                return False, False, "", "Приложение завершает работу"
            try:
                req = urllib.request.Request(url, data=body, headers=headers, method=method)
                with urllib.request.urlopen(req, timeout=cfg["submit_timeout"], context=ctx) as resp:
                    status = resp.status
                    text = resp.read(8192).decode("utf-8", errors="replace")
                ok = bool(success_re.search(text)) if success_re else (200 <= status < 300)
                detail = f"HTTP {status}: {_clean(text)}"
                return ok, (not ok), detail, ""
            except urllib.error.HTTPError as e:
                try:
                    text = e.read(8192).decode("utf-8", errors="replace")
                except Exception:
                    text = ""
                detail = f"HTTP {e.code}: {_clean(text)}"
                if success_re and success_re.search(text):
                    return True, False, detail, ""
                if 400 <= e.code < 500:
                    return False, True, detail, ""
                last_err = detail
            except Exception as e:
                last_err = _clean(str(e))
            if attempt < retries:
                self.closing.wait(min(2.0, 0.5 * (attempt + 1)))
        return False, False, detail, last_err

    def stats_by_status(self):
        rows = self.db.query("SELECT status, COUNT(*) AS c FROM flags GROUP BY status")
        return {r["status"]: r["c"] for r in rows}


class FlagSubmitter(threading.Thread):

    def __init__(self, flags, logger):
        super().__init__(daemon=True, name="flag-submitter")
        self.flags = flags
        self.logger = logger
        self._q = queue.Queue()

    def enqueue(self, flag_id, manual=False, force=False):
        if self.flags.closing.is_set():
            return
        self._q.put({"flag_id": flag_id, "manual": manual, "force": force})

    def stop(self):
        self.flags.closing.set()
        self._q.put(None)

    def pending(self):
        return self._q.qsize()

    def run(self):
        while True:
            item = self._q.get()
            try:
                if item is None:
                    return
                if self.flags.closing.is_set():
                    continue
                self.flags.submit_flag(item["flag_id"], manual=item["manual"], force=item["force"])
                delay = self.flags.settings.section("flags")["submit_delay"]
                if delay > 0 and not self._q.empty():
                    self.flags.closing.wait(delay)
            except Exception as e:
                self.logger.error(f"Очередь отправки флагов: {e}", source="flags")
            finally:
                self._q.task_done()
