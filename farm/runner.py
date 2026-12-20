import json
import os
import queue
import threading
import time
from dataclasses import dataclass, field

from .crawler import Crawler
from .exploits import plan_exploit, runtime_argv
from .internal import INTERNAL_HANDLERS
from .scope import host_of, normalize_url

STATUS_LABELS = {
    "queued": "в очереди",
    "running": "выполняется",
    "done": "готово",
    "failed": "ошибка",
    "timeout": "таймаут",
    "stopped": "остановлено",
}


@dataclass
class RunControl:
    run_id: int
    stop_event: threading.Event = field(default_factory=threading.Event)
    thread: threading.Thread | None = None


class Runner:
    def __init__(self, db, settings, logger, sandbox, flags, data_dir, project_root):
        self.db = db
        self.settings = settings
        self.logger = logger
        self.sandbox = sandbox
        self.flags = flags
        self.data_dir = str(data_dir)
        self.project_root = str(project_root)
        self.jobs_dir = os.path.join(self.data_dir, "jobs")
        self.runs_dir = os.path.join(self.data_dir, "runs")
        os.makedirs(self.jobs_dir, exist_ok=True)
        os.makedirs(self.runs_dir, exist_ok=True)
        self._queue = queue.Queue()
        self._lock = threading.RLock()
        self._controls = {}
        self._active = {}
        self._workers = []
        self._closing = False

    def ensure_workers(self):
        want = max(1, int(self.settings.section("runner")["workers"]))
        with self._lock:
            if self._closing:
                return
            while len(self._workers) < want:
                idx = len(self._workers) + 1
                t = threading.Thread(target=self._worker_loop, daemon=True, name=f"worker-{idx}")
                self._workers.append(t)
                t.start()

    def queue_size(self):
        return self._queue.qsize()

    def worker_count(self):
        with self._lock:
            return len(self._workers)

    def recover(self):
        now = time.time()
        jobs = self.db.scalar("SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running')")
        runs = self.db.scalar("SELECT COUNT(*) FROM runs WHERE status='running'")
        self.db.execute(
            "UPDATE jobs SET status='stopped', finished_at=?, error='прервано перезапуском' "
            "WHERE status IN ('queued','running')", (now,))
        self.db.execute(
            "UPDATE runs SET status='failed', finished_at=?, error='процесс был прерван (перезапуск)' "
            "WHERE status='running'", (now,))
        self.db.execute("UPDATE flags SET status='new' WHERE status IN ('queued','submitting')")
        if jobs or runs:
            self.logger.warn(f"Восстановление после перезапуска: прогонов {runs}, задач {jobs} помечено прерванными",
                             source="runner")

    def start_run(self, target_url, options=None):
        options = dict(options or {})
        url = normalize_url(target_url)
        if not url:
            raise ValueError("Некорректный URL цели (нужен http:// или https://)")
        if options.get("authorized") is not True:
            raise ValueError("Подтвердите, что цель входит в правила соревнования и авторизована")
        host = host_of(url)
        scope = self.settings.section("scope")
        if scope["require_scope"]:
            allowed = {h.lower().lstrip(".") for h in scope["hosts"]}
            if host not in allowed and not any(host.endswith("." + a) for a in allowed):
                raise ValueError(f"Хост «{host}» не входит в разрешённую область (scope). Добавьте его в настройках.")

        if options.get("exploit_ids") is not None:
            try:
                options["exploit_ids"] = [int(x) for x in options["exploit_ids"]]
            except (TypeError, ValueError):
                raise ValueError("exploit_ids: ожидается список числовых id")
        for key in ("max_pages", "max_depth"):
            val = options.get(key)
            if val in ("", None):
                options.pop(key, None)
            else:
                try:
                    options[key] = int(val)
                except (TypeError, ValueError):
                    raise ValueError(f"{key}: ожидается целое число")

        with self._lock:
            if self._closing:
                raise ValueError("Приложение завершает работу")
            for rid, c in self._controls.items():
                if c.thread and c.thread.is_alive():
                    raise ValueError(f"Уже выполняется прогон #{rid} — остановите его или дождитесь завершения")

            run_id = self.db.execute(
                "INSERT INTO runs(target_url, host, status, options, started_at) VALUES(?,?,?,?,?)",
                (url, host, "running", json.dumps(options, ensure_ascii=False), time.time()),
            )
            control = RunControl(run_id=run_id)
            self._controls[run_id] = control
            self.ensure_workers()
            self.logger.info(f"Запуск #{run_id}: {url}", source="runner", run_id=run_id)
            control.thread = threading.Thread(target=self._orchestrate, args=(run_id, url, options),
                                              daemon=True, name=f"run-{run_id}")
            control.thread.start()
        return run_id

    def stop_run(self, run_id):
        with self._lock:
            control = self._controls.get(run_id)
        run = self.db.query_one("SELECT * FROM runs WHERE id=?", (run_id,))
        if not run:
            raise LookupError("прогон не найден")
        alive = bool(control and control.thread and control.thread.is_alive())
        if not alive:
            if run["status"] == "running":
                self._mark_queued_stopped(run_id)
                self.db.execute("UPDATE runs SET status='stopped', finished_at=? WHERE id=?", (time.time(), run_id))
                return True
            raise ValueError("прогон уже завершён")
        control.stop_event.set()
        self.logger.warn(f"Запрошена остановка прогона #{run_id}", source="runner", run_id=run_id)
        self._mark_queued_stopped(run_id)
        self._kill_active(run_id)
        return True

    def stop_all(self):
        with self._lock:
            controls = list(self._controls.items())
        for run_id, control in controls:
            if control.thread and control.thread.is_alive():
                try:
                    self.stop_run(run_id)
                except Exception:
                    pass
        for _rid, control in controls:
            if control.thread and control.thread.is_alive():
                control.thread.join()

    def shutdown(self):
        with self._lock:
            self._closing = True
            workers = list(self._workers)
        self.stop_all()
        for _ in workers:
            self._queue.put(None)
        for worker in workers:
            worker.join()
        with self._lock:
            self._workers.clear()
        self.logger.info("PwnLoop остановлен", source="farm")

    def _mark_queued_stopped(self, run_id):
        self.db.execute(
            "UPDATE jobs SET status='stopped', finished_at=? WHERE run_id=? AND status='queued'",
            (time.time(), run_id))

    def _kill_active(self, run_id):
        with self._lock:
            procs = [(jid, proc) for jid, (rid, proc) in self._active.items() if rid == run_id]
        for _jid, proc in procs:
            self.sandbox.kill_tree(proc)

    def _orchestrate(self, run_id, target_url, options):
        control = self._controls[run_id]
        try:
            Crawler(self.db, self.settings, self.flags, self.logger).run(
                run_id, target_url, control.stop_event, overrides=options)
            if control.stop_event.is_set():
                self._mark_queued_stopped(run_id)
                self._kill_active(run_id)
                self._finalize(run_id, "stopped")
                return

            self._plan_jobs(run_id, target_url, options)

            while not control.stop_event.wait(0.5):
                pending = self.db.scalar(
                    "SELECT COUNT(*) FROM jobs WHERE run_id=? AND status IN ('queued','running')", (run_id,))
                if not pending:
                    break

            if control.stop_event.is_set():
                self._mark_queued_stopped(run_id)
                self._kill_active(run_id)
                time.sleep(0.2)
                self.db.execute(
                    "UPDATE jobs SET status='stopped', finished_at=? WHERE run_id=? AND status IN ('queued','running')",
                    (time.time(), run_id))
                self._finalize(run_id, "stopped")
            else:
                self._finalize(run_id, "completed")
        except Exception as e:
            self.logger.error(f"Сбой прогона #{run_id}: {e}", source="runner", run_id=run_id)
            self._mark_queued_stopped(run_id)
            self._kill_active(run_id)
            self._finalize(run_id, "failed", error=str(e))

    def _finalize(self, run_id, status, error=""):
        now = time.time()
        self.db.execute("UPDATE runs SET status=?, finished_at=?, error=? WHERE id=?",
                        (status, now, error or "", run_id))
        flags_count = self.db.scalar("SELECT COUNT(*) FROM flags WHERE run_id=?", (run_id,))
        self.db.execute("UPDATE runs SET flags_found=? WHERE id=?", (flags_count, run_id))
        run = self.db.query_one("SELECT * FROM runs WHERE id=?", (run_id,))
        jobs_total = self.db.scalar("SELECT COUNT(*) FROM jobs WHERE run_id=?", (run_id,))
        if status == "completed":
            self.logger.success(
                f"Прогон #{run_id} завершён: страниц {run['pages_found']}, задач {jobs_total}, флагов {flags_count}",
                source="runner", run_id=run_id)
        elif status == "stopped":
            self.logger.warn(
                f"Прогон #{run_id} остановлен: страниц {run['pages_found']}, флагов {flags_count}",
                source="runner", run_id=run_id)
        else:
            self.logger.error(f"Прогон #{run_id} завершился с ошибкой: {error}", source="runner", run_id=run_id)

    def _plan_jobs(self, run_id, target_url, options):
        run_dir = os.path.join(self.runs_dir, f"run_{run_id}")
        os.makedirs(run_dir, exist_ok=True)
        rows = self.db.query("SELECT * FROM exploits WHERE enabled=1 ORDER BY id")
        allowed_ids = options.get("exploit_ids")
        if allowed_ids is not None:
            rows = [r for r in rows if r["id"] in allowed_ids]
        if not rows:
            self.logger.warn("Нет включённых эксплойтов — прогон завершён после краулинга",
                             source="planner", run_id=run_id)
            return 0

        settings = self.settings.get()
        pages = self.db.query("SELECT url, kind, params, forms FROM pages WHERE run_id=? ORDER BY id", (run_id,))
        for p in pages:
            try:
                p["params"] = json.loads(p["params"] or "[]")
                p["forms"] = json.loads(p["forms"] or "[]")
            except (TypeError, ValueError):
                p["params"], p["forms"] = [], []

        total, used, skipped = 0, [], []
        for ex in rows:
            specs, reason = plan_exploit(ex, pages, target_url, settings, self.sandbox, run_dir,
                                         self.logger, run_id)
            if not specs:
                if reason:
                    skipped.append(ex["name"])
                    self.logger.warn(f"Эксплойт «{ex['name']}» пропущен: {reason}",
                                     source="planner", run_id=run_id)
                continue
            max_t = int(ex["max_targets"] or 0)
            if max_t and len(specs) >= max_t and ex["key"] in ("sqlmap", "dalfox"):
                self.logger.info(f"Эксплойт «{ex['name']}»: достигнут лимит целей ({max_t})",
                                 source="planner", run_id=run_id)
            for spec in specs:
                job_id = self.db.execute(
                    "INSERT INTO jobs(run_id, exploit_id, exploit_name, tool, target, kind, internal, argv, timeout, status, created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (run_id, ex["id"], ex["name"], spec.tool, spec.target, spec.kind, spec.internal,
                     json.dumps(spec.argv, ensure_ascii=False), spec.timeout, "queued", time.time()),
                )
                self._queue.put(job_id)
                total += 1
            used.append(f"{ex['name']} ×{len(specs)}")

        summary = f"Запланировано задач: {total}"
        if used:
            summary += " — " + ", ".join(used)
        if skipped:
            summary += "; пропущены: " + ", ".join(skipped)
        self.logger.info(summary, source="planner", run_id=run_id)
        return total

    def _worker_loop(self):
        while True:
            job_id = self._queue.get()
            try:
                if job_id is None:
                    return
                if self._closing:
                    continue
                job = self.db.query_one("SELECT * FROM jobs WHERE id=?", (job_id,))
                if not job or job["status"] != "queued":
                    continue
                with self._lock:
                    control = self._controls.get(job["run_id"])
                if control is None or control.stop_event.is_set():
                    self.db.execute(
                        "UPDATE jobs SET status='stopped', finished_at=? WHERE id=? AND status='queued'",
                        (time.time(), job_id))
                    continue
                self._execute_job(job, control)
            except Exception as e:
                self.logger.error(f"Воркер: ошибка задачи #{job_id}: {e}", source="runner")
                try:
                    self.db.execute(
                        "UPDATE jobs SET status='failed', error=?, finished_at=? WHERE id=? AND status IN ('queued','running')",
                        (str(e)[:500], time.time(), job_id))
                except Exception:
                    pass
            finally:
                self._queue.task_done()

    def _execute_job(self, job, control):
        job_id, run_id = job["id"], job["run_id"]
        settings = self.settings.get()
        self.db.execute("UPDATE jobs SET status='running', started_at=? WHERE id=?", (time.time(), job_id))
        self.logger.info(f"[job #{job_id}] {job['exploit_name']}: {job['target']}",
                         source="job", run_id=run_id, job_id=job_id)

        job_dir = os.path.join(self.jobs_dir, f"job_{job_id}")
        run_dir = os.path.join(self.runs_dir, f"run_{run_id}")
        os.makedirs(job_dir, exist_ok=True)
        argv_display = []
        output, exit_code, error, timed_out, duration = "", None, "", False, 0.0

        if job["kind"] == "internal":
            handler = INTERNAL_HANDLERS.get(job["internal"])
            t0 = time.time()
            if handler is None:
                output, exit_code, error = "", 1, f"неизвестная внутренняя задача: {job['internal']}"
            else:
                ctx = {
                    "settings": settings, "stop_event": control.stop_event,
                    "project_root": self.project_root, "data_dir": self.data_dir,
                    "logger": self.logger, "run_id": run_id, "job_id": job_id,
                }
                try:
                    output, exit_code, error = handler(job, ctx)
                except Exception as e:
                    output, exit_code, error = "", 1, f"ошибка внутренней задачи: {e}"
            duration = round(time.time() - t0, 3)
        else:
            try:
                template = json.loads(job["argv"] or "[]")
            except (TypeError, ValueError):
                template = []
            argv = runtime_argv(template, run_dir, job_dir, settings, self.project_root)
            argv_display = argv
            if not argv:
                self.db.execute(
                    "UPDATE jobs SET status='failed', error=?, finished_at=? WHERE id=?",
                    ("пустая команда", time.time(), job_id))
                return
            if control.stop_event.is_set():
                self.db.execute(
                    "UPDATE jobs SET status='stopped', argv=?, finished_at=? WHERE id=?",
                    (json.dumps(argv_display, ensure_ascii=False), time.time(), job_id))
                return

            def _on_spawn(proc):
                with self._lock:
                    self._active[job_id] = (run_id, proc)
                if control.stop_event.is_set():
                    self.sandbox.kill_tree(proc)

            res = self.sandbox.run(argv, timeout=job["timeout"], job_dir=job_dir, on_spawn=_on_spawn)
            with self._lock:
                self._active.pop(job_id, None)
            output, exit_code, error, timed_out, duration = (
                res.output, res.exit_code, res.error, res.timed_out, res.duration)

        try:
            with open(os.path.join(job_dir, "output.log"), "w", encoding="utf-8") as fh:
                fh.write(output or "")
        except OSError:
            pass

        new_flags = self.flags.process_text(
            output or "", run_id=run_id, job_id=job_id,
            exploit_name=job["exploit_name"], source_url=job["target"])

        if control.stop_event.is_set():
            status, error = "stopped", error or "остановлено пользователем"
        elif timed_out:
            status, error = "timeout", error or "таймаут"
        elif error and exit_code is None and job["kind"] != "internal":
            status = "failed"
        elif exit_code == 0:
            status = "done"
        else:
            status = "failed"
            error = error or f"код возврата {exit_code}"

        self.db.execute(
            "UPDATE jobs SET status=?, exit_code=?, duration=?, output_tail=?, flags_found=?, error=?, argv=?, finished_at=? WHERE id=?",
            (status, exit_code, duration, (output or "")[-12000:], len(new_flags),
             (error or "")[:500], json.dumps(argv_display, ensure_ascii=False), time.time(), job_id),
        )

        label = STATUS_LABELS.get(status, status)
        msg = f"[job #{job_id}] {job['exploit_name']}: {label} за {duration:.1f}с"
        if new_flags:
            msg += f", новых флагов: {len(new_flags)}"
        if status != "done" and error:
            msg += f" ({error})"
        if status == "done":
            if new_flags:
                self.logger.success(msg, source="job", run_id=run_id, job_id=job_id)
            else:
                self.logger.info(msg, source="job", run_id=run_id, job_id=job_id)
        elif status in ("timeout", "stopped"):
            self.logger.warn(msg, source="job", run_id=run_id, job_id=job_id)
        else:
            self.logger.error(msg, source="job", run_id=run_id, job_id=job_id)
