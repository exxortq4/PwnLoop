import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import http.cookiejar

from .scope import host_of


class Fetched:
    __slots__ = ("status", "headers", "body", "url", "error", "content_type", "charset")

    def __init__(self, status=None, headers=None, body=b"", url="", error="", content_type="", charset="utf-8"):
        self.status = status
        self.headers = headers or []
        self.body = body or b""
        self.url = url
        self.error = error
        self.content_type = content_type or ""
        self.charset = charset or "utf-8"

    def header(self, name, default=""):
        lname = name.lower()
        for k, v in self.headers:
            if k.lower() == lname:
                return v
        return default

    def headers_text(self):
        return "\n".join(f"{k}: {v}" for k, v in self.headers)

    def text(self):
        if not self.body:
            return ""
        try:
            return self.body.decode(self.charset, errors="replace")
        except (LookupError, UnicodeError):
            return self.body.decode("utf-8", errors="replace")


class _ScopedRedirectHandler(urllib.request.HTTPRedirectHandler):

    def __init__(self, allowed):
        super().__init__()
        self._allowed = allowed

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = host_of(newurl)
        if self._allowed is not None and not self._allowed(host):
            raise urllib.error.HTTPError(
                req.full_url, code, f"redirect blocked -> {newurl}", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _parse_content_type(value):
    if not value:
        return "", "utf-8"
    parts = [p.strip() for p in value.split(";")]
    ctype = parts[0].lower()
    charset = "utf-8"
    for p in parts[1:]:
        if p.lower().startswith("charset="):
            charset = p.split("=", 1)[1].strip().strip('"\'') or "utf-8"
    return ctype, charset


class HttpClient:

    def __init__(self, timeout=10, max_bytes=2_000_000, user_agent="PwnLoop/1.0",
                 verify_ssl=False, allowed_hosts=None, request_delay=0.0):
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.user_agent = user_agent
        self.allowed_hosts = allowed_hosts
        self.request_delay = max(0.0, float(request_delay or 0))
        self._throttle_lock = threading.Lock()
        self._last_request = 0.0

        ctx = None
        if not verify_ssl:
            ctx = ssl._create_unverified_context()
        handlers = [
            _ScopedRedirectHandler(allowed_hosts),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        ]
        if ctx is not None:
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self.opener = urllib.request.build_opener(*handlers)

    def _throttle(self):
        if self.request_delay <= 0:
            return
        with self._throttle_lock:
            wait = self.request_delay - (time.time() - self._last_request)
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.time()

    def fetch(self, url, method="GET", data=None, headers=None, timeout=None, max_bytes=None):
        max_bytes = self.max_bytes if max_bytes is None else max_bytes
        hdrs = {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9,ru;q=0.8",
        }
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        self._throttle()
        try:
            resp = self.opener.open(req, timeout=timeout or self.timeout)
            try:
                body = resp.read(max_bytes + 1)[:max_bytes]
                status = getattr(resp, "status", None) or resp.getcode()
                resp_headers = list(resp.headers.items()) if resp.headers else []
                final_url = resp.geturl()
                ctype, charset = _parse_content_type(resp.headers.get("Content-Type", "") if resp.headers else "")
            finally:
                try:
                    resp.close()
                except Exception:
                    pass
            return Fetched(status, resp_headers, body, final_url, "", ctype, charset)
        except urllib.error.HTTPError as e:
            try:
                body = e.read(max_bytes + 1)[:max_bytes]
            except Exception:
                body = b""
            resp_headers = list(e.headers.items()) if e.headers else []
            ctype, charset = _parse_content_type(e.headers.get("Content-Type", "") if e.headers else "")
            return Fetched(e.code, resp_headers, body, url, "", ctype, charset)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            reason = getattr(e, "reason", None) or str(e)
            return Fetched(None, [], b"", url, str(reason))
        except Exception as e:
            return Fetched(None, [], b"", url, str(e))
