from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


CASES = {
    "sqli": ("SQLi", "Запрос к базе", "В демонстрационной выборке появилась лишняя запись.", "id=02 · user=demo · role=reader"),
    "xss": ("XSS", "Предпросмотр сообщения", "Разметка показана как текст. Браузер не выполняет её.", "&lt;strong&gt;Демо-сообщение&lt;/strong&gt;"),
    "lfi": ("LFI", "Просмотр документа", "Содержимое вымышленного документа задано в памяти.", "demo.ini · mode=training"),
}


def page(case):
    cards = "".join(
        f'<a href="/{key}" aria-current="{"page" if key == case else "false"}">'
        f'<small>0{i} / СЦЕНАРИЙ</small><b>{label}</b>{title}</a>'
        for i, (key, (label, title, *_)) in enumerate(CASES.items(), 1)
    )
    result = "<h2>Выберите сценарий</h2><p>На каждой странице есть один учебный флаг.</p>"
    if case:
        label, title, description, sample = CASES[case]
        result = (
            f"<h2>{title}</h2><p>{description}</p><pre>{sample}</pre>"
            f"<small>ТЕСТОВЫЙ ФЛАГ</small><code>flag{{demo_{case}_only}}</code>"
        )
    return f"""<!doctype html>
<html lang="ru">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Учебная лаборатория</title>
<style>
* {{ box-sizing:border-box }}
body {{ margin:0;background:#17171b;color:#fafafa;font:16px/1.5 system-ui }}
main {{ width:min(920px,92%);margin:7vh auto }}
header {{ display:flex;justify-content:space-between;border-bottom:1px solid #44444c;padding-bottom:18px }}
a {{ color:inherit;text-decoration:none }}
h1 {{ font-size:clamp(30px,5vw,52px);letter-spacing:-.04em;margin:40px 0 0 }}
p,nav a {{ color:#c0c3ce }}
nav {{ display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px;margin:32px 0 18px }}
nav a,section {{ background:#26262e;border:1px solid #40404b;border-radius:16px;padding:24px }}
nav a:hover,nav a[aria-current=page] {{ border-color:#83edc7;background:#223431 }}
small,code {{ color:#83edc7;letter-spacing:.06em }}
b,code {{ display:block;font-size:1.6rem;margin:10px 0;overflow-wrap:anywhere }}
h2 {{ margin:0 }}
pre {{ background:#17171b;padding:16px;white-space:pre-wrap;border-radius:8px }}
</style>
<main>
<header><a href="/">PwnLoop / Lab</a><small>LOCAL DEMO</small></header>
<h1>Учебная лаборатория</h1>
<p>Статические примеры без реальных уязвимостей. Все данные вымышлены.</p>
<nav>{cards}</nav>
<section>{result}</section>
</main></html>""".encode()


class LabHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path).path
        if path != "/" and path not in {"/" + key for key in CASES}:
            self.send_error(404)
            return
        body = page(path[1:])
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def serve(port=8081):
    with ThreadingHTTPServer(("127.0.0.1", port), LabHandler) as server:
        print(f"http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    serve()
