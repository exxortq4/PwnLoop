import json
import re
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from html.parser import HTMLParser
from urllib.parse import parse_qs, urljoin, urlsplit

from .httpz import HttpClient
from .scope import (UNSAFE_URL_RE, host_in_scope, host_of, is_asset,
                    normalize_url)

JS_PATH_RE = re.compile(r"""["'`](/(?!/)[A-Za-z0-9_\-./~%]{1,300}(?:\?[^"'`<>\s]{0,300})?)["'`]""")
JS_CALL_RE = re.compile(
    r"""(?:fetch|\.open|axios(?:\.\w+)?|\.get|\.post|\.put|\.ajax)\s*\(\s*["'`]([^"'`\s<>]{1,400})["'`]""",
    re.IGNORECASE,
)


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.forms = []
        self.title = ""
        self.scripts = []
        self.base = ""
        self._in_title = False
        self._in_script = False
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "script":
            self._in_script = True
            if a.get("src"):
                self.links.append(a["src"])
        elif tag == "base":
            if a.get("href"):
                self.base = a["href"]
        elif tag in ("a", "area", "link"):
            if a.get("href"):
                self.links.append(a["href"])
        elif tag in ("img", "iframe", "embed", "source", "video", "audio", "track"):
            if a.get("src"):
                self.links.append(a["src"])
        elif tag == "form":
            self._form = {
                "action": a.get("action", ""),
                "method": (a.get("method") or "get").lower(),
                "inputs": [],
            }
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select", "button") and self._form is not None:
            name = a.get("name", "")
            if name:
                itype = (a.get("type") or ("submit" if tag == "button" else "text")).lower()
                self._form["inputs"].append({"name": name, "type": itype, "value": a.get("value", "")})
        elif tag == "meta":
            if (a.get("http-equiv") or "").lower() == "refresh":
                m = re.search(r"url\s*=\s*['\"]?([^'\"\s;]+)", a.get("content", ""), re.IGNORECASE)
                if m:
                    self.links.append(m.group(1))

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "script":
            self._in_script = False
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._in_script:
            self.scripts.append(data)
        elif self._in_title and len(self.title) < 300:
            self.title += data


def _clean_title(title):
    return re.sub(r"\s+", " ", title or "").strip()[:200]


def _extract_js_endpoints(text, base_url, limit=30):
    found, seen = [], set()
    for rx in (JS_PATH_RE, JS_CALL_RE):
        for m in rx.finditer(text):
            raw = m.group(1).strip()
            if not raw or raw.startswith("//") or "${" in raw or raw.startswith("data:"):
                continue
            nu = normalize_url(urljoin(base_url, raw))
            if not nu or nu in seen:
                continue
            if is_asset(nu) and not urlsplit(nu).path.lower().endswith(".js"):
                continue
            seen.add(nu)
            found.append(nu)
            if len(found) >= limit:
                return found
    return found


class Crawler:
    def __init__(self, db, settings, flags, logger):
        self.db = db
        self.settings = settings
        self.flags = flags
        self.logger = logger

    def _fetch_one(self, client, url, cfg):
        res = client.fetch(url)
        if res.status is None:
            return None
        ctype = (res.content_type or "").lower()
        text = res.text()
        parts = urlsplit(url)
        path_lower = parts.path.lower()
        params = sorted(set(parse_qs(parts.query, keep_blank_values=True).keys()))
        headers_text = res.headers_text()
        base = {"status": res.status, "content_type": ctype, "size": len(res.body),
                "params": params, "headers_text": headers_text, "text": text}

        is_js = path_lower.endswith(".js") or "javascript" in ctype or "ecmascript" in ctype
        if is_js:
            candidates = _extract_js_endpoints(text, url) if cfg["scan_js"] else []
            base.update({"kind": "js", "title": "", "forms": [], "candidates": candidates})
            return base

        is_html = "html" in ctype or (not ctype and text.lstrip()[:1] == "<")
        if is_html:
            parser = _PageParser()
            try:
                parser.feed(text)
                parser.close()
            except Exception:
                pass
            page_base = urljoin(url, parser.base) if parser.base else url
            forms = []
            for f in parser.forms:
                action = urljoin(page_base, f["action"]) if f["action"] else url
                if action.lower().startswith(("javascript:", "mailto:", "tel:", "data:")):
                    action = url
                inputs = f["inputs"][:60]
                if inputs:
                    forms.append({"action": action, "method": f["method"], "inputs": inputs})
            candidates = []
            for raw in parser.links:
                raw = (raw or "").strip()
                if not raw or raw.startswith(("#", "javascript:", "mailto:", "tel:", "data:", "about:", "blob:")):
                    continue
                candidates.append(urljoin(page_base, raw))
            if cfg["scan_js"]:
                inline = "\n".join(parser.scripts)
                if inline.strip():
                    candidates.extend(_extract_js_endpoints(inline, page_base))
            base.update({"kind": "page", "title": _clean_title(parser.title), "forms": forms, "candidates": candidates})
            return base

        is_text = ctype.startswith("text/") or "json" in ctype or "xml" in ctype or ctype == ""
        if is_text and text:
            base.update({"kind": "page", "title": "", "forms": [], "candidates": []})
            return base
        return None

    def _accept(self, candidate, target_host, cfg, allowed):
        nu = normalize_url(candidate)
        if not nu or len(nu) > 2000:
            return None
        parts = urlsplit(nu)
        if not allowed(host_of(nu)):
            return None
        if UNSAFE_URL_RE.search(parts.path):
            return None
        if is_asset(nu):
            if not (cfg["scan_js"] and parts.path.lower().endswith(".js")):
                return None
        return nu

    def run(self, run_id, target_url, stop_event, overrides=None):
        cfg = self.settings.section("crawler")
        overrides = overrides or {}
        if overrides.get("max_pages"):
            cfg["max_pages"] = max(1, int(overrides["max_pages"]))
        if overrides.get("max_depth") is not None:
            cfg["max_depth"] = max(0, int(overrides["max_depth"]))

        start_url = normalize_url(target_url)
        if not start_url:
            raise ValueError("Некорректный URL цели")
        target_host = host_of(start_url)
        scope_hosts = self.settings.section("scope")["hosts"]

        def allowed(host):
            return host_in_scope(host, target_host, scope_hosts, cfg["follow_subdomains"])

        client = HttpClient(
            timeout=cfg["timeout"], max_bytes=cfg["max_body_bytes"],
            user_agent=cfg["user_agent"], verify_ssl=cfg["verify_ssl"],
            allowed_hosts=allowed, request_delay=cfg["request_delay"],
        )

        frontier = deque([(start_url, 0)])
        seen = {start_url}
        saved = js_saved = new_flags = failed = 0
        max_seen = max(int(cfg["max_pages"]) * 8, 2000)
        self.logger.info(
            f"Краулинг: старт {start_url} (лимит {cfg['max_pages']} стр., глубина {cfg['max_depth']})",
            source="crawler", run_id=run_id,
        )

        pool = ThreadPoolExecutor(max_workers=int(cfg["concurrency"]), thread_name_prefix="crawl")
        try:
            while frontier and not stop_event.is_set() and saved < cfg["max_pages"]:
                batch = []
                while (frontier and len(batch) < int(cfg["concurrency"]) * 2
                       and saved + len(batch) < cfg["max_pages"]):
                    batch.append(frontier.popleft())
                futures = {pool.submit(self._fetch_one, client, u, cfg): (u, d) for u, d in batch}
                for fut in as_completed(futures):
                    if stop_event.is_set():
                        break
                    url, depth = futures[fut]
                    try:
                        res = fut.result()
                    except Exception as e:
                        failed += 1
                        self.logger.debug(f"[crawl] ошибка {url}: {e}", source="crawler", run_id=run_id)
                        continue
                    if not res:
                        failed += 1
                        continue
                    saved += 1
                    self.db.execute(
                        "INSERT OR IGNORE INTO pages(run_id, url, status, title, content_type, size, depth, kind, params, forms, found_at) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                        (run_id, url, res["status"], res["title"], res["content_type"], res["size"], depth,
                         res["kind"], json.dumps(res["params"], ensure_ascii=False),
                         json.dumps(res["forms"], ensure_ascii=False), time.time()),
                    )
                    self.db.execute("UPDATE runs SET pages_found=? WHERE id=?", (saved, run_id))
                    if res["kind"] == "js":
                        js_saved += 1

                    flag_text = res["text"] + "\n" + res["headers_text"]
                    new_flags += len(self.flags.process_text(
                        flag_text, run_id=run_id, exploit_name="crawler", source_url=url))

                    if depth < cfg["max_depth"]:
                        for cand in res["candidates"]:
                            if len(seen) >= max_seen:
                                break
                            nu = self._accept(cand, target_host, cfg, allowed)
                            if nu and nu not in seen:
                                seen.add(nu)
                                frontier.append((nu, depth + 1))
                    if saved % 25 == 0:
                        self.logger.info(
                            f"[crawl] страниц: {saved}, в очереди: {len(frontier)}, JS: {js_saved}, флагов: {new_flags}",
                            source="crawler", run_id=run_id,
                        )
                    if saved >= cfg["max_pages"] or stop_event.is_set():
                        break
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        stats = {"pages": saved, "js": js_saved, "flags": new_flags, "failed": failed,
                 "stopped": stop_event.is_set()}
        if stop_event.is_set():
            self.logger.warn(f"Краулинг остановлен: страниц {saved}, JS {js_saved}, новых флагов {new_flags}",
                             source="crawler", run_id=run_id)
        else:
            self.logger.success(
                f"Краулинг завершён: страниц {saved} (JS {js_saved}), новых флагов {new_flags}, ошибок запросов {failed}",
                source="crawler", run_id=run_id,
            )
        return stats
