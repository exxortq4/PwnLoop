import re
from urllib.parse import urldefrag, urlsplit, urlunsplit

_SAFE_SCHEMES = ("http", "https")

UNSAFE_URL_RE = re.compile(
    r"(?:^|/)(?:logout|log-out|signout|sign-out|delete|remove|destroy|unsubscribe)(?:[/?.]|$)",
    re.IGNORECASE,
)

ASSET_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp", ".tif", ".tiff",
    ".css", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp4", ".webm", ".mp3", ".wav", ".ogg", ".avi", ".mov", ".m4a", ".flv",
    ".pdf", ".zip", ".rar", ".7z", ".gz", ".tar", ".tgz", ".bz2", ".xz",
    ".exe", ".dll", ".so", ".bin", ".apk", ".jar", ".iso", ".dmg", ".msi",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".map",
}


def normalize_url(url):
    if not url or not isinstance(url, str):
        return None
    url = url.strip()
    if not url:
        return None
    url, _fragment = urldefrag(url)
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    scheme = (parts.scheme or "").lower()
    if scheme not in _SAFE_SCHEMES:
        return None
    try:
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not hostname:
        return None
    hostname = hostname.lower()
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    netloc = hostname
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{hostname}:{port}"
    if parts.username:
        creds = parts.username + (":" + parts.password if parts.password else "")
        netloc = f"{creds}@{netloc}"
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def host_of(url):
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def origin_of(url):
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def is_asset(url):
    try:
        path = urlsplit(url).path.lower()
    except ValueError:
        return True
    for ext in ASSET_EXTS:
        if path.endswith(ext):
            return True
    return False


def host_in_scope(host, target_host, scope_hosts, follow_subdomains=False):
    host = (host or "").lower()
    target_host = (target_host or "").lower()
    if not host:
        return False
    if host == target_host:
        return True
    if follow_subdomains and target_host and host.endswith("." + target_host):
        return True
    allowed = {h.lower().lstrip(".") for h in (scope_hosts or [])}
    if host in allowed:
        return True
    if follow_subdomains and any(host.endswith("." + a) for a in allowed):
        return True
    return False
