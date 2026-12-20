import copy
import json
import re
import threading

DEFAULT_FLAG_PATTERN = r"(?i)\b[A-Za-z0-9_\-]{0,24}(?:flag|ctf|htb|thm|secret|key)[A-Za-z0-9_\-]{0,24}\{[^{}\r\n]{2,200}\}"

DEFAULTS = {
    "competition": {
        "name": "CTF",
        "team": "",
    },
    "scope": {
        "hosts": [],
        "require_scope": False,
    },
    "flags": {
        "patterns": [
            DEFAULT_FLAG_PATTERN,
            r"[A-Z0-9_]{3,24}\{[A-Za-z0-9_\-+/=!@#$%^&*.,:;?]{4,200}\}",
        ],
        "submit_enabled": False,
        "submit_dry_run": True,
        "submit_url": "",
        "submit_method": "POST",
        "submit_format": "json",
        "submit_field": "flag",
        "auth_header": "",
        "auth_value": "",
        "success_regex": r"(?i)(correct|accepted|success|already|stolen|valid|good|верно|принят|успеш|флаг\s+зачт)",
        "submit_retries": 2,
        "submit_delay": 0.5,
        "submit_timeout": 10,
        "verify_ssl": True,
    },
    "crawler": {
        "max_pages": 150,
        "max_depth": 3,
        "concurrency": 4,
        "timeout": 10,
        "max_body_bytes": 2_000_000,
        "scan_js": True,
        "verify_ssl": False,
        "follow_subdomains": False,
        "request_delay": 0.0,
        "user_agent": "Mozilla/5.0 (X11; Linux x86_64) PwnLoop/1.0",
    },
    "runner": {
        "workers": 3,
        "default_timeout": 300,
        "max_output_kb": 200,
    },
    "isolation": {
        "mode": "subprocess",
        "docker_image": "pwnloop-runner:latest",
        "mem_limit": "512m",
        "cpus": "1.0",
        "pids_limit": 256,
        "fsize_mb": 200,
    },
    "tools": {
        "nmap": {"args": "-sV -Pn -T4 --top-ports 1000"},
        "sqlmap": {"args": "--batch --random-agent --level=1 --risk=1 --threads=4 --timeout=15 --retries=1"},
        "nikto": {"args": "-nointeractive -maxtime 180s"},
        "nuclei": {"args": "-silent -no-color -timeout 10 -retries 1"},
        "ffuf": {"args": "-mc 200,204,301,302,307,401,403 -s -t 20",
                 "wordlist": "wordlists/common.txt"},
        "dalfox": {"args": "--silent --worker 8 --timeout 10"},
    },
}

_SECTION_KEYS = set(DEFAULTS.keys())


def _deep_merge(base, patch):
    out = copy.deepcopy(base)
    for k, v in (patch or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _as_list(value):
    if isinstance(value, list):
        return [str(x).strip() for x in value if str(x).strip()]
    if isinstance(value, str):
        return [line.strip() for line in re.split(r"[\r\n,]+", value) if line.strip()]
    raise ValueError("ожидается список или строки через перевод строки")


def _cast_like(default, value, name):
    if isinstance(default, bool):
        if isinstance(value, bool):
            return value
        raise ValueError(f"{name}: ожидается true/false")
    if isinstance(default, int):
        try:
            return int(value)
        except (TypeError, ValueError):
            raise ValueError(f"{name}: ожидается целое число")
    if isinstance(default, float):
        try:
            return float(value)
        except (TypeError, ValueError):
            raise ValueError(f"{name}: ожидается число")
    if isinstance(default, str):
        return "" if value is None else str(value)
    if isinstance(default, list):
        return _as_list(value)
    raise ValueError(f"{name}: неподдерживаемый тип")


class Settings:
    def __init__(self, db, logger=None):
        self.db = db
        self.logger = logger
        self._lock = threading.RLock()
        self._data = copy.deepcopy(DEFAULTS)
        self.reload()
        self._persist_defaults()

    def reload(self):
        with self._lock:
            self._reload()

    def _reload(self):
        rows = self.db.query("SELECT key, value FROM settings")
        stored = {}
        for row in rows:
            if row["key"] in DEFAULTS:
                try:
                    stored[row["key"]] = json.loads(row["value"])
                except Exception:
                    pass
        self._data = _deep_merge(DEFAULTS, stored)

    def _persist_defaults(self):
        for section in DEFAULTS:
            if not self.db.query_one("SELECT 1 AS x FROM settings WHERE key=?", (section,)):
                self.db.execute(
                    "INSERT INTO settings(key, value) VALUES(?, ?)",
                    (section, json.dumps(self._data[section], ensure_ascii=False)),
                )

    def get(self):
        with self._lock:
            return copy.deepcopy(self._data)

    def section(self, name):
        with self._lock:
            return copy.deepcopy(self._data[name])

    def update(self, patch):
        with self._lock:
            merged = self._merge_patch(patch)
            self._validate(merged)
            with self.db.transaction() as conn:
                for section in patch:
                    if section in DEFAULTS:
                        conn.execute(
                            "INSERT INTO settings(key, value) VALUES(?, ?) "
                            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (section, json.dumps(merged[section], ensure_ascii=False)),
                        )
            self._data = merged
        if self.logger:
            self.logger.info("Настройки обновлены", source="settings")
        return copy.deepcopy(merged)

    def _merge_patch(self, patch):
        if not isinstance(patch, dict):
            raise ValueError("ожидается JSON-объект")
        merged = copy.deepcopy(self._data)
        for section, values in patch.items():
            if section not in DEFAULTS:
                continue
            if not isinstance(values, dict):
                raise ValueError(f"{section}: ожидается объект")
            for key, value in values.items():
                default = DEFAULTS[section].get(key)
                if isinstance(default, dict):
                    if not isinstance(value, dict):
                        raise ValueError(f"{section}.{key}: ожидается объект")
                    target = merged[section].setdefault(key, {})
                    for tk, tv in value.items():
                        dflt = default.get(tk)
                        if isinstance(dflt, int) and not isinstance(dflt, bool):
                            try:
                                tv = int(tv)
                            except (TypeError, ValueError):
                                raise ValueError(f"{section}.{key}.{tk}: ожидается целое число")
                        elif isinstance(dflt, float):
                            try:
                                tv = float(tv)
                            except (TypeError, ValueError):
                                raise ValueError(f"{section}.{key}.{tk}: ожидается число")
                        else:
                            tv = "" if tv is None else str(tv)
                        target[tk] = tv
                    continue
                if default is None:
                    continue
                if section == "isolation" and key == "pids_limit" and type(value) is not int:
                    raise ValueError("isolation.pids_limit: ожидается целое число")
                if section == "flags" and key == "auth_value" and not isinstance(value, str):
                    raise ValueError("flags.auth_value: ожидается строка")
                casted = _cast_like(default, value, f"{section}.{key}")
                if isinstance(casted, str) and key in ("args", "submit_url", "submit_field", "success_regex"):
                    casted = casted.strip() if key != "args" else casted.strip()
                merged[section][key] = casted
        return merged

    def _validate(self, data):
        f = data["flags"]
        if not f["patterns"]:
            raise ValueError("flags.patterns: нужен хотя бы один шаблон флага")
        for pat in f["patterns"]:
            try:
                re.compile(pat)
            except re.error as e:
                raise ValueError(f"flags.patterns: некорректный regex «{pat}»: {e}")
        if f["success_regex"]:
            try:
                re.compile(f["success_regex"])
            except re.error as e:
                raise ValueError(f"flags.success_regex: некорректный regex: {e}")
        if f["submit_method"] not in ("GET", "POST"):
            raise ValueError("flags.submit_method: только GET или POST")
        if f["submit_format"] not in ("json", "form", "query"):
            raise ValueError("flags.submit_format: json, form или query")
        if f["submit_url"] and not re.match(r"^https?://", f["submit_url"]):
            raise ValueError("flags.submit_url: должен начинаться с http:// или https://")
        if not (0 <= f["submit_retries"] <= 10):
            raise ValueError("flags.submit_retries: 0..10")
        if not (0 <= f["submit_delay"] <= 600):
            raise ValueError("flags.submit_delay: 0..600")
        if not (1 <= f["submit_timeout"] <= 120):
            raise ValueError("flags.submit_timeout: 1..120")
        c = data["crawler"]
        if not (1 <= c["max_pages"] <= 100000):
            raise ValueError("crawler.max_pages: 1..100000")
        if not (0 <= c["max_depth"] <= 20):
            raise ValueError("crawler.max_depth: 0..20")
        if not (1 <= c["concurrency"] <= 32):
            raise ValueError("crawler.concurrency: 1..32")
        if not (1 <= c["timeout"] <= 120):
            raise ValueError("crawler.timeout: 1..120")
        if not (0 <= c["request_delay"] <= 60):
            raise ValueError("crawler.request_delay: 0..60")
        if not (1 <= c["max_body_bytes"] <= 50_000_000):
            raise ValueError("crawler.max_body_bytes: 1..50000000")
        r = data["runner"]
        if not (1 <= r["workers"] <= 32):
            raise ValueError("runner.workers: 1..32")
        if not (1 <= r["max_output_kb"] <= 5120):
            raise ValueError("runner.max_output_kb: 1..5120")
        if not (5 <= r["default_timeout"] <= 86400):
            raise ValueError("runner.default_timeout: 5..86400")
        iso = data["isolation"]
        if iso["mode"] not in ("subprocess", "docker"):
            raise ValueError("isolation.mode: subprocess или docker")
        if not (1 <= iso["fsize_mb"] <= 10240):
            raise ValueError("isolation.fsize_mb: 1..10240")
        if not (16 <= iso["pids_limit"] <= 10000):
            raise ValueError("isolation.pids_limit: 16..10000")

    def flag_patterns(self):
        compiled = []
        for pat in self.section("flags")["patterns"]:
            try:
                compiled.append(re.compile(pat))
            except re.error:
                continue
        return compiled
