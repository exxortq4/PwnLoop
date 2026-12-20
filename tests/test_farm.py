import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from farm.flags import FlagManager
from farm.scope import normalize_url

ACCEPTED = {"flag{page_comment_flag}", "flag{js_flag_123}", "flag{custom_exploit_flag}"}
RECEIVED = []


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/":
            html = ("<html><head><title>Test Target</title></head><body>"
                    "<a href='/page?x=1'>page</a> <a href='/form.php'>form</a> "
                    "<a href='/static/app.js'>js</a> <a href='/logout'>exit</a> "
                    "<a href='http://example.com/outside'>ext</a> "
                    "<a href='/image.png'>img</a>"
                    "<script>fetch('/inline/endpoint')</script></body></html>")
            self._send(200, html)
        elif path == "/page":
            html = ("<html><head><title>Page</title></head><body>hello<!-- flag{page_comment_flag} -->"
                    "<form action='/form.php' method='post'><input name='q'><input type='submit'></form>"
                    "</body></html>")
            self._send(200, html)
        elif path == "/static/app.js":
            self._send(200, "const API = '/api/flag'; // flag{js_flag_123}\n", "application/javascript")
        elif path == "/api/flag":
            self._send(200, "CTF{api_flag_456}", "text/plain")
        elif path == "/inline/endpoint":
            self._send(200, "ok", "text/plain")
        elif path == "/form.php":
            self._send(200, "<html><body><form method='post'><input name='u'></form>FLAG{form_page_flag}</body></html>")
        elif path == "/flag.txt":
            self._send(200, "FLAG{sensitive_path_flag}", "text/plain")
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /secret\n", "text/plain")
        elif path == "/image.png":
            self._send(200, b"\x89PNG\r\n\x1a\n", "image/png")
        elif path == "/slow":
            self._send(200, "slow", "text/plain")
        elif path == "/submit":
            self._send(200, "{\"msg\":\"wrong method\"}", "application/json")
        elif path == "/never":
            self._send(404, "nope", "text/plain")
        else:
            if path == "/api/flag":
                return
            self._send(404, "not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b""
        if self.path == "/submit":
            try:
                payload = json.loads(raw.decode("utf-8"))
                value = payload.get("flag", "")
            except Exception:
                value = ""
            RECEIVED.append(value)
            if value in ACCEPTED:
                self._send(200, json.dumps({"msg": "correct, flag accepted"}), "application/json")
            else:
                self._send(200, json.dumps({"msg": "wrong flag"}), "application/json")
        else:
            self._send(404, "not found", "text/plain")


def setUpModule():
    global SERVER, PORT, BASE
    SERVER = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    PORT = SERVER.server_address[1]
    BASE = f"http://127.0.0.1:{PORT}"
    threading.Thread(target=SERVER.serve_forever, daemon=True).start()


def tearDownModule():
    SERVER.shutdown()
    SERVER.server_close()


class FlagExtractTests(unittest.TestCase):
    def test_extract_and_dedupe(self):
        from farm.db import Database
        from farm.logger import FarmLogger
        from farm.settings import Settings

        tmp = tempfile.mkdtemp(prefix="ef_extract_")
        try:
            db = Database(os.path.join(tmp, "t.db"))
            logger = FarmLogger(db, os.path.join(tmp, "t.log"), echo=False)
            settings = Settings(db, logger)
            fm = FlagManager(db, settings, logger)
            text = "a flag{one} b CTF{two} c flag{one} body{color:red} .x{margin:0} HTB{three} FLAG{four}"
            found = fm.extract(text)
            self.assertEqual(found, ["flag{one}", "CTF{two}", "HTB{three}", "FLAG{four}"])
            self.assertEqual(fm.extract("body{color:red} .cls{x:1} div{a:b}"), [])
            fid1, created1 = fm.ingest("flag{one}")
            fid2, created2 = fm.ingest("flag{one}")
            self.assertTrue(created1)
            self.assertFalse(created2)
            self.assertEqual(fid1, fid2)
            row = db.query_one("SELECT * FROM flags WHERE id=?", (fid1,))
            self.assertEqual(row["hits"], 2)
            self.assertEqual(db.scalar("SELECT COUNT(*) FROM flags"), 1)
            self.assertEqual(fm.process_text("x flag{one} y flag{five}"), ["flag{five}"])
            self.assertEqual(len(fm.process_text("flag{five}")), 0)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_normalize_url(self):
        self.assertEqual(normalize_url("HTTP://Example.COM:80/a?b=1#frag"), "http://example.com/a?b=1")
        self.assertEqual(normalize_url("https://host:443"), "https://host/")
        self.assertIsNone(normalize_url("javascript:alert(1)"))
        self.assertIsNone(normalize_url("ftp://host/x"))


class FarmEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from farm.core import Farm

        cls.tmp = tempfile.mkdtemp(prefix="ef_e2e_")
        cls.farm = Farm(data_dir=cls.tmp, project_root=ROOT, echo_logs=False)
        farm = cls.farm

        farm.db.execute("UPDATE exploits SET enabled=0")
        farm.db.execute("UPDATE exploits SET enabled=1 WHERE key='sensitive_paths'")

        cls.script = os.path.join(cls.tmp, "exploit_flag.py")
        with open(cls.script, "w", encoding="utf-8") as fh:
            fh.write("print('flag{custom_exploit_flag}')\n")

        cls.exploit_id = farm.db.execute(
            "INSERT INTO exploits(name, description, kind, tool, scope, enabled, shell, command, timeout, max_targets, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            ("Тестовый эксплойт", "печатает флаг", "custom",
             os.path.basename(sys.executable).replace(".exe", ""), "host", 1, 0,
             f"{sys.executable} {cls.script}", 60, 10, time.time()),
        )

        cls.slow_script = os.path.join(cls.tmp, "slow.py")
        with open(cls.slow_script, "w", encoding="utf-8") as fh:
            fh.write("import time\nprint('starting', flush=True)\ntime.sleep(120)\nprint('flag{never_reached}')\n")
        cls.slow_id = farm.db.execute(
            "INSERT INTO exploits(name, description, kind, tool, scope, enabled, shell, command, timeout, max_targets, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            ("Медленный эксплойт", "", "custom", "", "host", 0, 0,
             f"{sys.executable} {cls.slow_script}", 300, 1, time.time()),
        )

        farm.settings.update({
            "competition": {"name": "TestCTF", "team": "farm"},
            "flags": {
                "submit_enabled": True, "submit_dry_run": False,
                "submit_url": BASE + "/submit", "submit_method": "POST",
                "submit_format": "json", "submit_field": "flag",
                "submit_retries": 0, "submit_delay": 0.0, "submit_timeout": 5,
            },
            "crawler": {"max_pages": 50, "max_depth": 3, "concurrency": 3, "timeout": 5, "request_delay": 0.0},
        })

        cls.run_id = farm.runner.start_run(BASE + "/", {"authorized": True, "max_pages": 50, "max_depth": 3})
        deadline = time.time() + 40
        while time.time() < deadline:
            status = farm.db.scalar("SELECT status FROM runs WHERE id=?", (cls.run_id,))
            if status != "running":
                break
            time.sleep(0.2)
        cls.final_status = farm.db.scalar("SELECT status FROM runs WHERE id=?", (cls.run_id,))
        deadline = time.time() + 15
        while time.time() < deadline:
            pending = farm.db.scalar("SELECT COUNT(*) FROM flags WHERE status IN ('queued','submitting')")
            if pending == 0 and farm.submitter.pending() == 0:
                break
            time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.farm.shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_01_run_completed(self):
        self.assertEqual(self.final_status, "completed")
        run = self.farm.db.query_one("SELECT * FROM runs WHERE id=?", (self.run_id,))
        self.assertGreaterEqual(run["pages_found"], 5)
        self.assertGreaterEqual(run["flags_found"], 6)

    def test_02_crawler_scope_and_forms(self):
        urls = [p["url"] for p in self.farm.db.query("SELECT url FROM pages WHERE run_id=?", (self.run_id,))]
        self.assertIn(BASE + "/", urls)
        self.assertIn(BASE + "/page?x=1", urls)
        self.assertIn(BASE + "/static/app.js", urls)
        self.assertIn(BASE + "/api/flag", urls)
        self.assertIn(BASE + "/inline/endpoint", urls)
        self.assertIn(BASE + "/form.php", urls)
        self.assertNotIn(BASE + "/logout", urls)
        self.assertFalse(any("example.com" in u for u in urls))
        self.assertFalse(any(u.endswith("image.png") for u in urls))

        page = self.farm.db.query_one("SELECT * FROM pages WHERE run_id=? AND url=?", (self.run_id, BASE + "/page?x=1"))
        self.assertEqual(json.loads(page["params"]), ["x"])
        forms = json.loads(page["forms"])
        self.assertEqual(forms[0]["action"], BASE + "/form.php")
        self.assertEqual(forms[0]["inputs"][0]["name"], "q")
        js_page = self.farm.db.query_one("SELECT kind FROM pages WHERE run_id=? AND url=?", (self.run_id, BASE + "/static/app.js"))
        self.assertEqual(js_page["kind"], "js")

    def test_03_flags_collected_and_deduped(self):
        values = {r["value"] for r in self.farm.db.query("SELECT value FROM flags")}
        expected = {
            "flag{page_comment_flag}", "flag{js_flag_123}", "CTF{api_flag_456}",
            "FLAG{sensitive_path_flag}", "flag{custom_exploit_flag}", "FLAG{form_page_flag}",
        }
        self.assertTrue(expected.issubset(values), f"нет флагов: {expected - values}")
        total = self.farm.db.scalar("SELECT COUNT(*) FROM flags")
        unique = self.farm.db.scalar("SELECT COUNT(DISTINCT value) FROM flags")
        self.assertEqual(total, unique)

    def test_04_submission_statuses_and_history(self):
        by_value = {r["value"]: r for r in self.farm.db.query("SELECT * FROM flags")}
        for v in ACCEPTED:
            self.assertEqual(by_value[v]["status"], "accepted", v)
            self.assertIn(v, RECEIVED)
        self.assertEqual(by_value["FLAG{sensitive_path_flag}"]["status"], "rejected")
        self.assertEqual(by_value["CTF{api_flag_456}"]["status"], "rejected")
        self.assertGreaterEqual(by_value["flag{page_comment_flag}"]["submit_attempts"], 1)

        hist = self.farm.db.query("SELECT action, COUNT(*) c FROM flag_history GROUP BY action")
        actions = {h["action"]: h["c"] for h in hist}
        self.assertGreaterEqual(actions.get("found", 0), 6)
        self.assertGreaterEqual(actions.get("accepted", 0), len(ACCEPTED))
        self.assertGreaterEqual(actions.get("rejected", 0), 2)

    def test_05_jobs_and_exploit_planner(self):
        jobs = self.farm.db.query("SELECT * FROM jobs WHERE run_id=?", (self.run_id,))
        names = {j["exploit_name"] for j in jobs}
        self.assertIn("Чувствительные пути", names)
        self.assertIn("Тестовый эксплойт", names)
        for j in jobs:
            self.assertIn(j["status"], ("done",), f"задача {j['id']} в статусе {j['status']}: {j['error']}")
        sql_job = [j for j in jobs if j["exploit_name"] == "Тестовый эксплойт"][0]
        self.assertEqual(sql_job["flags_found"], 1)

    def test_06_overview_and_queries(self):
        ov = self.farm.overview()
        self.assertEqual(ov["competition"]["name"], "TestCTF")
        self.assertGreaterEqual(ov["stats"]["flags_total"], 6)
        self.assertGreaterEqual(ov["stats"]["pages_total"], 5)
        self.assertIn("flags_by_status", ov["stats"])
        self.assertIsNotNone(ov["current_run"])
        self.assertTrue(any(f["value"] == "flag{page_comment_flag}" for f in self.farm.flags_list(search="page_comment")))
        self.assertTrue(len(self.farm.flags_history(10)) == 10)
        self.assertTrue(len(self.farm.logs_list(after_id=0, level="success")) >= 1)

    def test_07_settings_validation(self):
        with self.assertRaises(ValueError):
            self.farm.settings.update({"flags": {"patterns": ["[unclosed"]}})
        with self.assertRaises(ValueError):
            self.farm.settings.update({"flags": {"submit_url": "ftp://bad"}})
        with self.assertRaises(ValueError):
            self.farm.settings.update({"crawler": {"max_pages": 0}})
        with self.assertRaises(ValueError):
            self.farm.settings.update({"flags": {"submit_method": "DELETE"}})
        res = self.farm.settings.update({"scope": {"hosts": "ctf.example.com, 10.0.0.5\nfoo.bar"}})
        self.assertEqual(res["scope"]["hosts"], ["ctf.example.com", "10.0.0.5", "foo.bar"])
        self.farm.settings.update({"scope": {"hosts": [], "require_scope": False}})

    def test_08_scope_guard(self):
        with self.assertRaises(ValueError):
            self.farm.runner.start_run(BASE + "/", {"authorized": False})
        with self.assertRaises(ValueError):
            self.farm.runner.start_run("not-a-url", {"authorized": True})
        self.farm.settings.update({"scope": {"hosts": ["allowed.example"], "require_scope": True}})
        try:
            with self.assertRaises(ValueError):
                self.farm.runner.start_run(BASE + "/", {"authorized": True})
        finally:
            self.farm.settings.update({"scope": {"hosts": [], "require_scope": False}})

    def test_09_stop_run_kills_process(self):
        farm = self.farm
        farm.db.execute("UPDATE exploits SET enabled=0")
        farm.db.execute("UPDATE exploits SET enabled=1 WHERE id=?", (self.slow_id,))
        try:
            run_id = farm.runner.start_run(BASE + "/", {"authorized": True, "max_pages": 2, "max_depth": 0})
            deadline = time.time() + 20
            while time.time() < deadline:
                running = farm.db.scalar("SELECT COUNT(*) FROM jobs WHERE run_id=? AND status='running'", (run_id,))
                if running:
                    break
                time.sleep(0.1)
            self.assertEqual(running, 1, "медленная задача не стартовала")
            time.sleep(0.5)
            self.assertTrue(farm.runner.stop_run(run_id))
            deadline = time.time() + 10
            while time.time() < deadline:
                if farm.db.scalar("SELECT status FROM runs WHERE id=?", (run_id,)) == "stopped":
                    break
                time.sleep(0.1)
            self.assertEqual(farm.db.scalar("SELECT status FROM runs WHERE id=?", (run_id,)), "stopped")
            deadline = time.time() + 5
            while time.time() < deadline:
                if farm.db.scalar("SELECT COUNT(*) FROM jobs WHERE run_id=? AND status='stopped'", (run_id,)):
                    break
                time.sleep(0.1)
            self.assertEqual(farm.db.scalar("SELECT COUNT(*) FROM jobs WHERE run_id=? AND status='stopped'", (run_id,)), 1)
            self.assertIsNone(farm.db.query_one("SELECT id FROM flags WHERE value='flag{never_reached}'"))
        finally:
            farm.db.execute("UPDATE exploits SET enabled=0")
            farm.db.execute("UPDATE exploits SET enabled=1")
            farm.db.execute("UPDATE exploits SET enabled=0 WHERE kind='custom'")


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app import create_app

        cls.tmp = tempfile.mkdtemp(prefix="ef_api_")
        cls.app = create_app(data_dir=cls.tmp, project_root=ROOT, echo_logs=False)
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls.app.config["FARM"].shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_index_and_overview(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("PWNLOOP", r.get_data(as_text=True))
        r = self.client.get("/api/overview")
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertIn("stats", data)
        self.assertIn("tools", data)
        self.assertEqual(len(data["runs"]), 0)

    def test_exploit_crud(self):
        r = self.client.get("/api/exploits")
        ex = r.get_json()["exploits"]
        self.assertEqual(len([e for e in ex if e["builtin"]]), 7)

        r = self.client.post("/api/exploits", json={
            "name": "My tool", "description": "d", "command": "echo {url}", "scope": "page",
            "timeout": 30, "max_targets": 5, "shell": False})
        self.assertEqual(r.status_code, 201)
        eid = r.get_json()["exploit"]["id"]
        self.assertEqual(r.get_json()["exploit"]["tool"], "echo")

        r = self.client.patch(f"/api/exploits/{eid}", json={"name": "Renamed", "enabled": False, "command": "printf {host}"})
        self.assertEqual(r.status_code, 200)
        e = r.get_json()["exploit"]
        self.assertEqual(e["name"], "Renamed")
        self.assertFalse(e["enabled"])
        self.assertEqual(e["tool"], "printf")

        r = self.client.post("/api/exploits", json={"name": "", "command": "x"})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/exploits", json={"name": "bad", "command": "x", "scope": "universe"})
        self.assertEqual(r.status_code, 400)

        builtin = [e for e in self.client.get("/api/exploits").get_json()["exploits"] if e["key"] == "nmap"][0]
        r = self.client.patch(f"/api/exploits/{builtin['id']}", json={"enabled": False, "name": "Hacked"})
        self.assertEqual(r.status_code, 200)
        e = r.get_json()["exploit"]
        self.assertFalse(e["enabled"])
        self.assertNotEqual(e["name"], "Hacked")
        r = self.client.delete(f"/api/exploits/{builtin['id']}")
        self.assertEqual(r.status_code, 400)

        r = self.client.delete(f"/api/exploits/{eid}")
        self.assertEqual(r.status_code, 200)
        r = self.client.delete(f"/api/exploits/{eid}")
        self.assertEqual(r.status_code, 404)

    def test_settings_api(self):
        r = self.client.get("/api/settings")
        s = r.get_json()["settings"]
        self.assertIn("flags", s)
        r = self.client.put("/api/settings", json={"competition": {"name": "My CTF", "team": "A"}})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["settings"]["competition"]["name"], "My CTF")
        r = self.client.put("/api/settings", json={"flags": {"patterns": ["("]}})
        self.assertEqual(r.status_code, 400)
        self.assertIn("error", r.get_json())

    def test_run_validation_and_logs(self):
        r = self.client.post("/api/runs", json={"target_url": "http://127.0.0.1:1/", "authorized": False})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/flags/999/submit", json={})
        self.assertEqual(r.status_code, 404)
        r = self.client.post("/api/flags/submit-pending", json={})
        self.assertEqual(r.status_code, 400)
        r = self.client.get("/api/logs?after_id=0")
        self.assertEqual(r.status_code, 200)
        self.assertIn("logs", r.get_json())
        r = self.client.get("/api/jobs/999/output")
        self.assertEqual(r.status_code, 404)


if __name__ == "__main__":
    unittest.main(verbosity=2)
