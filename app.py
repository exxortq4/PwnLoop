#!/usr/bin/env python3

import atexit
import os
import socket
import subprocess
import sys
import threading
import time

from flask import Flask, Response, jsonify, render_template, request

from farm import __version__
from farm.core import Farm

APP_DIR = os.path.dirname(os.path.abspath(__file__))


class _LabManager:
    """Manage the local demo lab (lab.py) subprocess."""

    def __init__(self, logger, port=8081):
        self.logger = logger
        self.port = port
        self.url = f"http://127.0.0.1:{port}"
        self._lock = threading.Lock()
        self._proc = None

    def _port_open(self):
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=0.25):
                return True
        except OSError:
            return False

    def status(self):
        with self._lock:
            managed = self._proc is not None and self._proc.poll() is None
            if not managed:
                self._proc = None
        running = managed or self._port_open()
        return {"running": running, "managed": managed, "url": self.url}

    def start(self):
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return {"running": True, "managed": True, "url": self.url}
            if self._port_open():
                return {"running": True, "managed": False, "url": self.url}
            lab_path = os.path.join(APP_DIR, "lab.py")
            if not os.path.isfile(lab_path):
                raise LookupError("файл lab.py не найден")
            self._proc = subprocess.Popen(
                [sys.executable, lab_path],
                cwd=APP_DIR,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        deadline = time.time() + 2.0
        while time.time() < deadline:
            if self._port_open():
                break
            time.sleep(0.1)
        self.logger.info(f"Учебная лаборатория запущена: {self.url}", source="lab")
        return self.status()

    def stop(self):
        with self._lock:
            proc = self._proc
            self._proc = None
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
            self.logger.info("Учебная лаборатория остановлена", source="lab")
            return {"running": False, "managed": False, "url": self.url}
        running = self._port_open()
        return {"running": running, "managed": False, "external": running, "url": self.url}


def create_app(data_dir=None, project_root=None, echo_logs=True):
    farm = Farm(data_dir=data_dir, project_root=project_root or APP_DIR, echo_logs=echo_logs)
    lab = _LabManager(farm.logger)
    app = Flask(__name__,
                template_folder=os.path.join(APP_DIR, "farm", "templates"),
                static_folder=os.path.join(APP_DIR, "farm", "static"))
    app.config["FARM"] = farm
    app.config["LAB"] = lab
    app.json.ensure_ascii = False

    @app.errorhandler(ValueError)
    def _value_error(e):
        return jsonify({"error": str(e)}), 400

    @app.errorhandler(LookupError)
    def _lookup_error(e):
        return jsonify({"error": str(e).strip("'")}), 404

    @app.errorhandler(404)
    def _not_found(_e):
        if request.path.startswith("/api/"):
            return jsonify({"error": "не найдено"}), 404
        return render_template("index.html"), 404

    @app.errorhandler(405)
    def _method_not_allowed(_e):
        return jsonify({"error": "метод не поддерживается"}), 405

    def body():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise ValueError("Ожидается корректный JSON-объект")
        return data

    def boolean(data, key, default=False):
        value = data.get(key, default)
        if not isinstance(value, bool):
            raise ValueError(f"{key}: ожидается true/false")
        return value

    @app.get("/")
    def index():
        return render_template("index.html", version=__version__)

    @app.get("/api/health")
    def health():
        return jsonify({"ok": True, "version": __version__})

    @app.get("/api/overview")
    def overview():
        return jsonify(farm.overview())

    @app.get("/api/lab")
    def lab_status():
        return jsonify(lab.status())

    @app.post("/api/lab/start")
    def lab_start():
        return jsonify(lab.start())

    @app.post("/api/lab/stop")
    def lab_stop():
        return jsonify(lab.stop())

    @app.get("/api/runs")
    def runs_list():
        return jsonify({"runs": farm.runs_with_counts(50)})

    @app.post("/api/runs")
    def runs_start():
        data = body()
        options = {
            "authorized": boolean(data, "authorized"),
            "exploit_ids": data.get("exploit_ids"),
            "max_pages": data.get("max_pages"),
            "max_depth": data.get("max_depth"),
        }
        run_id = farm.runner.start_run(data.get("target_url", ""), options)
        return jsonify({"run_id": run_id}), 201

    @app.get("/api/runs/<int:run_id>")
    def run_detail(run_id):
        run = farm.run_detail(run_id)
        if not run:
            raise LookupError("прогон не найден")
        return jsonify({"run": run})

    @app.post("/api/runs/<int:run_id>/stop")
    def run_stop(run_id):
        farm.runner.stop_run(run_id)
        return jsonify({"ok": True, "run_id": run_id})

    @app.get("/api/exploits")
    def exploits_list():
        return jsonify({"exploits": farm.exploits_list(), "tools": farm.tool_status()})

    @app.post("/api/exploits")
    def exploits_create():
        data = body()
        name = str(data.get("name", "")).strip()
        command = str(data.get("command", "")).strip()
        description = str(data.get("description", "")).strip()[:2000]
        scope = str(data.get("scope", "host")).strip()
        shell = boolean(data, "shell")
        if not name:
            raise ValueError("Укажите название эксплойта")
        if len(name) > 120:
            raise ValueError("Название слишком длинное (максимум 120 символов)")
        if not command:
            raise ValueError("Укажите команду эксплойта")
        if scope not in ("host", "page", "params"):
            raise ValueError("scope: допустимо host, page или params")
        try:
            timeout = int(data.get("timeout", 300))
            max_targets = int(data.get("max_targets", 25))
        except (TypeError, ValueError):
            raise ValueError("timeout и max_targets должны быть числами")
        if not (5 <= timeout <= 86400):
            raise ValueError("timeout: 5..86400 секунд")
        if not (0 <= max_targets <= 5000):
            raise ValueError("max_targets: 0..5000 (0 = без лимита)")
        tool = ""
        if not shell:
            first = command.split()[0] if command.split() else ""
            tool = first.replace("\\", "/").split("/")[-1]
        exploit_id = farm.db.execute(
            "INSERT INTO exploits(name, description, kind, tool, scope, enabled, shell, command, timeout, max_targets, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (name, description, "custom", tool, scope, boolean(data, "enabled", True),
             shell, command, timeout, max_targets, __import__("time").time()),
        )
        farm.logger.info(f"Добавлен кастомный эксплойт «{name}» (#{exploit_id})", source="exploits")
        row = farm.db.query_one("SELECT * FROM exploits WHERE id=?", (exploit_id,))
        from farm.exploits import exploit_public
        return jsonify({"exploit": exploit_public(row, farm.sandbox)}), 201

    @app.patch("/api/exploits/<int:exploit_id>")
    def exploits_update(exploit_id):
        row = farm.db.query_one("SELECT * FROM exploits WHERE id=?", (exploit_id,))
        if not row:
            raise LookupError("эксплойт не найден")
        data = body()
        updates = {}
        is_builtin = row["kind"] == "builtin"

        if "enabled" in data:
            updates["enabled"] = int(boolean(data, "enabled"))
        if "timeout" in data:
            try:
                timeout = int(data["timeout"])
            except (TypeError, ValueError):
                raise ValueError("timeout: ожидается число")
            if not (5 <= timeout <= 86400):
                raise ValueError("timeout: 5..86400 секунд")
            updates["timeout"] = timeout
        if "max_targets" in data:
            try:
                mt = int(data["max_targets"])
            except (TypeError, ValueError):
                raise ValueError("max_targets: ожидается число")
            if not (0 <= mt <= 5000):
                raise ValueError("max_targets: 0..5000")
            updates["max_targets"] = mt

        if not is_builtin:
            if "name" in data:
                name = str(data["name"]).strip()
                if not name:
                    raise ValueError("Название не может быть пустым")
                updates["name"] = name[:120]
            if "description" in data:
                updates["description"] = str(data["description"]).strip()[:2000]
            if "command" in data:
                command = str(data["command"]).strip()
                if not command:
                    raise ValueError("Команда не может быть пустой")
                updates["command"] = command
            if "scope" in data:
                scope = str(data["scope"]).strip()
                if scope not in ("host", "page", "params"):
                    raise ValueError("scope: допустимо host, page или params")
                updates["scope"] = scope
            if "shell" in data:
                updates["shell"] = int(boolean(data, "shell"))
            if "tool" in updates or "command" in updates or "shell" in updates:
                new_row_shell = updates.get("shell", row["shell"])
                new_cmd = updates.get("command", row["command"])
                tool = ""
                if not new_row_shell and new_cmd.split():
                    tool = new_cmd.split()[0].replace("\\", "/").split("/")[-1]
                updates["tool"] = tool

        if updates:
            cols = ", ".join(f"{k}=?" for k in updates)
            farm.db.execute(f"UPDATE exploits SET {cols} WHERE id=?", (*updates.values(), exploit_id))
        row = farm.db.query_one("SELECT * FROM exploits WHERE id=?", (exploit_id,))
        from farm.exploits import exploit_public
        return jsonify({"exploit": exploit_public(row, farm.sandbox)})

    @app.delete("/api/exploits/<int:exploit_id>")
    def exploits_delete(exploit_id):
        row = farm.db.query_one("SELECT * FROM exploits WHERE id=?", (exploit_id,))
        if not row:
            raise LookupError("эксплойт не найден")
        if row["kind"] == "builtin":
            raise ValueError("Встроенный эксплойт нельзя удалить — его можно только отключить")
        farm.db.execute("DELETE FROM exploits WHERE id=?", (exploit_id,))
        farm.logger.info(f"Удалён кастомный эксплойт «{row['name']}» (#{exploit_id})", source="exploits")
        return jsonify({"ok": True})

    @app.get("/api/pages")
    def pages_list():
        run_id = request.args.get("run_id", type=int)
        return jsonify({"pages": farm.pages_list(run_id=run_id)})

    @app.get("/api/jobs")
    def jobs_list():
        run_id = request.args.get("run_id", type=int)
        status = request.args.get("status") or None
        limit = request.args.get("limit", default=300, type=int)
        return jsonify({"jobs": farm.jobs_list(run_id=run_id, status=status, limit=min(max(limit, 1), 2000))})

    @app.get("/api/jobs/<int:job_id>")
    def job_detail(job_id):
        job = farm.db.query_one("SELECT j.*, r.target_url FROM jobs j LEFT JOIN runs r ON r.id=j.run_id WHERE j.id=?", (job_id,))
        if not job:
            raise LookupError("задача не найдена")
        return jsonify({"job": job})

    @app.get("/api/jobs/<int:job_id>/output")
    def job_output(job_id):
        job = farm.db.query_one("SELECT * FROM jobs WHERE id=?", (job_id,))
        if not job:
            raise LookupError("задача не найдена")
        path = os.path.join(str(farm.data_dir), "jobs", f"job_{job_id}", "output.log")
        text = job.get("output_tail") or ""
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                pass
        return Response(text, mimetype="text/plain; charset=utf-8")

    @app.get("/api/flags")
    def flags_list():
        status = request.args.get("status") or None
        search = request.args.get("q") or None
        return jsonify({"flags": farm.flags_list(status=status, search=search)})

    @app.get("/api/flags/history")
    def flags_history():
        return jsonify({"history": farm.flags_history(limit=300)})

    @app.post("/api/flags/<int:flag_id>/submit")
    def flag_submit(flag_id):
        flag = farm.db.query_one("SELECT * FROM flags WHERE id=?", (flag_id,))
        if not flag:
            raise LookupError("флаг не найден")
        data = body()
        result = farm.flags.submit_flag(flag_id, manual=True, force=boolean(data, "force"))
        return jsonify({"result": result})

    @app.post("/api/flags/submit-pending")
    def flags_submit_pending():
        data = body()
        force = boolean(data, "force")
        cfg = farm.settings.section("flags")
        if not cfg["submit_url"]:
            raise ValueError("URL отправки не настроен (Настройки → Отправка флагов)")
        rows = farm.db.query(
            "SELECT id, value FROM flags WHERE status NOT IN ('accepted','queued','submitting') ORDER BY id")
        for r in rows:
            farm.db.execute("UPDATE flags SET status='queued' WHERE id=?", (r["id"],))
            farm.flags.history(r["id"], r["value"], "queued", "ручная отправка из интерфейса")
            farm.submitter.enqueue(r["id"], manual=True, force=force)
        return jsonify({"queued": len(rows)})

    @app.get("/api/logs")
    def logs_list():
        after_id = request.args.get("after_id", default=0, type=int)
        run_id = request.args.get("run_id", type=int)
        level = request.args.get("level") or None
        if level == "all":
            level = None
        limit = request.args.get("limit", default=300, type=int)
        tail = request.args.get("tail") == "1"
        return jsonify({"logs": farm.logs_list(after_id=after_id, run_id=run_id, level=level,
                                               limit=min(max(limit, 1), 1000), tail=tail)})

    def public_settings(snapshot):
        flags = snapshot["flags"]
        flags["auth_value_set"] = bool(flags.pop("auth_value", ""))
        response = jsonify({"settings": snapshot})
        response.cache_control.no_store = True
        return response

    @app.get("/api/settings")
    def settings_get():
        return public_settings(farm.settings.get())

    @app.put("/api/settings")
    def settings_put():
        data = body()
        updated = farm.settings.update(data)
        return public_settings(updated)

    return app


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    host = os.environ.get("PWNLOOP_HOST", "127.0.0.1")
    try:
        port = int(os.environ.get("PWNLOOP_PORT", "5000"))
    except ValueError:
        port = 5000

    app = create_app()
    farm = app.config["FARM"]
    atexit.register(app.config["LAB"].stop)
    atexit.register(farm.shutdown)
    print("=" * 62)
    print(f"  PWNLOOP v{__version__} — CTF automation")
    print(f"  Веб-интерфейс: http://{host}:{port}")
    print(f"  Данные:        {farm.data_dir}")
    print("  Используйте только на авторизованных целях (правила CTF).")
    print("=" * 62)
    app.run(host=host, port=port, debug=False, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
