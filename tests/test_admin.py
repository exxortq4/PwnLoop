import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from app import create_app
from farm.settings import Settings


class AdminTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = create_app(data_dir=tmp.name, echo_logs=False)
        app.testing = True
        self.farm = app.config["FARM"]
        self.addCleanup(self.farm.shutdown)
        self.client = app.test_client()

    def test_bad_body_and_booleans(self):
        for raw in ("{", "[]", "false", "null", ""):
            with self.subTest(raw=raw):
                result = self.client.put("/api/settings", data=raw, content_type="application/json")
                self.assertEqual(result.status_code, 400)
        with patch.object(self.farm.runner, "start_run") as start:
            for value in ("false", "true", 1, None):
                self.assertEqual(self.client.post("/api/runs", json={"authorized": value}).status_code, 400)
                self.assertEqual(self.client.put("/api/settings", json={
                    "flags": {"submit_dry_run": value}}).status_code, 400)
            start.assert_not_called()
        self.assertTrue(self.farm.settings.section("flags")["submit_dry_run"])

    def test_dry_run_requires_explicit_override(self):
        self.farm.settings.update({"flags": {"submit_url": "https://example.invalid"}})
        self.farm.db.execute("INSERT INTO flags(value, hash, first_seen, last_seen) VALUES('sample','test',0,0)")
        with patch.object(self.farm.flags, "_do_request") as send:
            for endpoint in ("/api/flags/1/submit", "/api/flags/submit-pending"):
                self.assertEqual(self.client.post(endpoint, json={"force": "false"}).status_code, 400)
                self.assertEqual(self.client.post(endpoint, data="{", content_type="application/json").status_code, 400)
            result = self.client.post("/api/flags/1/submit", json={})
            self.assertEqual(result.json["result"]["status"], "dry_run")
            send.assert_not_called()

    def test_token_is_write_only(self):
        token = "test-token"
        for update in ({"flags": {"auth_value": token}}, {"competition": {"name": "B"}}):
            put = self.client.put("/api/settings", json=update)
            for response in (put, self.client.get("/api/settings")):
                self.assertEqual(response.status_code, 200)
                self.assertNotIn(token, response.get_data(as_text=True))
                self.assertNotIn("auth_value", response.json["settings"]["flags"])
                self.assertTrue(response.json["settings"]["flags"]["auth_value_set"])
                self.assertTrue(response.cache_control.no_store)
            self.assertEqual(self.farm.settings.section("flags")["auth_value"], token)
        cleared = self.client.put("/api/settings", json={"flags": {"auth_value": ""}})
        self.assertFalse(cleared.json["settings"]["flags"]["auth_value_set"])

    def test_pids_range(self):
        for value in (-1, 15, 16.5, 10001, True, 16, 10000):
            result = self.client.put("/api/settings", json={"isolation": {"pids_limit": value}})
            self.assertEqual(result.status_code, 200 if value in (16, 10000) else 400)

    def test_atomic_settings(self):
        before = self.farm.settings.get()
        self.farm.db.execute(
            "CREATE TRIGGER reject_scope BEFORE UPDATE ON settings WHEN new.key='scope' "
            "BEGIN SELECT RAISE(ABORT, 'simulated failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.farm.settings.update({"competition": {"name": "new"}, "scope": {"require_scope": True}})
        self.assertEqual(self.farm.settings.get(), before)
        self.assertEqual(Settings(self.farm.db).get(), before)

    def test_parallel_updates(self):
        barrier = threading.Barrier(2)

        def update(change):
            barrier.wait(timeout=5)
            self.farm.settings.update(change)

        with ThreadPoolExecutor(2) as pool:
            list(pool.map(update, ({"competition": {"team": "B"}}, {"scope": {"require_scope": True}})))
        data = self.farm.settings.get()
        self.assertEqual(data["competition"]["team"], "B")
        self.assertTrue(data["scope"]["require_scope"])
        self.assertEqual(data, Settings(self.farm.db).get())

    def test_job_summary_omits_output(self):
        self.farm.db.execute(
            "INSERT INTO jobs(run_id,exploit_name,target,output_tail,created_at,status) "
            "VALUES(1,'sample','dummy','sample-output',0,'done')")
        job = self.client.get("/api/jobs").json["jobs"][0]
        self.assertNotIn("output_tail", job)
        self.assertNotIn("argv", job)
        self.assertEqual(self.client.get("/api/jobs/1/output").data, b"sample-output")

    def test_shutdown_is_idempotent(self):
        threads = [*self.farm.runner._workers, self.farm.submitter]
        self.farm.shutdown()
        self.farm.shutdown()
        self.assertFalse(any(t.is_alive() for t in threads))

    def test_navigation(self):
        html = self.client.get("/").get_data(as_text=True)
        self.assertEqual(html.count('data-view="'), 7)
        self.assertEqual(html.count('role="tab"'), 8)
        self.assertEqual(html.count('role="tabpanel"'), 8)
        self.assertIn('id="authValue" type="password"', html)
