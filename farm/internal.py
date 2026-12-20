from urllib.parse import urlsplit

from .httpz import HttpClient

SENSITIVE_PATHS = [
    "robots.txt", "sitemap.xml", ".well-known/security.txt",
    ".git/HEAD", ".git/config", ".svn/entries", ".hg/requires", ".DS_Store", ".htaccess",
    ".env", ".env.bak", ".env.local", ".env.production",
    "index.php~", "index.php.bak", "index.bak", "config.php.bak", "config.bak",
    "backup.zip", "www.zip", "site.zip", "backup.tar.gz", "backup.7z",
    "db.sql", "dump.sql", "backup.sql",
    "flag", "flag.txt", "flag.php", "flag.html", "getflag", "flag/",
    "api/flag", "api/v1/flag", "static/flag.txt", "js/flag.js",
    "admin", "admin/", "login", "debug", "console", "phpinfo.php", "info.php",
    "server-status", "actuator", "actuator/env", "actuator/health",
    "swagger.json", "openapi.json", "api-docs", "v2/api-docs", "swagger-ui.html",
    "crossdomain.xml", "package.json", "composer.json",
]

INTERESTING_STATUSES = {200, 201, 204, 206, 301, 302, 303, 307, 308, 401, 403, 405, 500}


def internal_sensitive_paths(job, ctx):
    base = job["target"]
    if not base.endswith("/"):
        base += "/"
    host = (urlsplit(base).hostname or "").lower()
    cfg = ctx["settings"]["crawler"]
    stop_event = ctx["stop_event"]

    client = HttpClient(
        timeout=min(8, int(cfg["timeout"])),
        max_bytes=128_000,
        user_agent=cfg["user_agent"],
        verify_ssl=cfg["verify_ssl"],
        allowed_hosts=lambda h: (h or "").lower() == host,
    )

    lines = []
    for path in SENSITIVE_PATHS:
        if stop_event.is_set():
            break
        url = base + path.lstrip("/")
        res = client.fetch(url)
        if res.status is None or res.status not in INTERESTING_STATUSES:
            continue
        ctype = res.content_type or "-"
        location = res.header("Location")
        note = f" -> {location}" if location else ""
        lines.append(f"[{res.status}] {url} ({ctype}, {len(res.body)} байт{note})")
        if res.status in (301, 302, 303, 307, 308) or not res.body:
            continue
        text = res.text()
        if text and not ctype.startswith(("image/", "audio/", "video/", "font/")):
            lines.append(text[:64_000])
    return "\n".join(lines), 0, ""


INTERNAL_HANDLERS = {
    "sensitive_paths": internal_sensitive_paths,
}
