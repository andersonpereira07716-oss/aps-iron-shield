import os
import json
import socket
import urllib.parse
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = BASE_DIR / ".env"

if ENV_FILE.exists():
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")


def send_telegram_alert(text: str) -> dict:
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return {"sent": False, "reason": "Configure TELEGRAM_BOT_TOKEN e TELEGRAM_CHAT_ID no .env"}

    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    data = urllib.parse.urlencode({
        "chat_id": TELEGRAM_CHAT_ID,
        "text": text,
    }).encode("utf-8")

    try:
        req = urllib.request.Request(url, data=data, method="POST")
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return {"sent": bool(body.get("ok")), "telegram_response": body}
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        return {"sent": False, "reason": f"HTTP {exc.code}: {err_body}"}
    except Exception as exc:
        return {"sent": False, "reason": str(exc)}



import time as _is_time
_IS_LAST_HIT = {}
IRON_SHIELD_RATE_WINDOW = 6

def _iron_shield_allow(client_ip, bucket):
    now = _is_time.time()
    key = f"{client_ip}:{bucket}"
    prev = _IS_LAST_HIT.get(key, 0.0)
    if now - prev < IRON_SHIELD_RATE_WINDOW:
        return False, int(IRON_SHIELD_RATE_WINDOW - (now - prev)) + 1
    _IS_LAST_HIT[key] = now
    return True, 0


from pathlib import Path as _IsPath
import json as _is_json
import datetime as _is_dt

APS_EVENT_LOG_FILE = _IsPath(__file__).resolve().parent.parent / "data" / "events.jsonl"
APS_EVENT_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

def _log_event(kind, title, details=""):
    try:
        entry = {
            "ts": _is_dt.datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
            "kind": kind,
            "title": title,
            "details": details,
        }
        with APS_EVENT_LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(_is_json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass

class IronShieldHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, file_path: Path):
        if not file_path.exists():
            self._send_json(404, {"error": "index.html não encontrado"})
            return
        body = file_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self._send_json(200, {"ok": True})

    def do_GET(self):
        if self.path == "/api/logs":
            lines = APS_EVENT_LOG_FILE.read_text(encoding="utf-8").splitlines()[-20:] if APS_EVENT_LOG_FILE.exists() else []
            items = []
            for ln in lines:
                try:
                    items.append(_is_json.loads(ln))
                except Exception:
                    pass
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(_is_json.dumps({"ok": True, "events": items}, ensure_ascii=False).encode("utf-8"))
            return
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send_html(BASE_DIR / "index.html")
        elif path == "/health":
            self._send_json(200, {"status": "online", "service": "APS IRON-SHIELD API"})
        elif path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
        else:
            self._send_json(404, {"error": "Rota não encontrada"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            self._send_json(400, {"error": "JSON inválido"})
            return

        if path == "/api/alert":
            _log_event("alert", "Alerta enviado", self.client_address[0])
            title = data.get("title", "Evento de segurança")
            ip = data.get("ip", "N/A")
            level = data.get("level", "medio")
            details = data.get("details", "")
            ts = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
            msg = (
                f"APS IRON-SHIELD - ALERTA [{level.upper()}]\n"
                f"Evento: {title}\n"
                f"Origem/IP: {ip}\n"
                f"Hora: {ts}"
            )
            if details:
                msg += f"\nDetalhes: {details}"

            tg = send_telegram_alert(msg)
            self._send_json(200, {"ok": True, "timestamp": ts, "telegram": tg})
            return

        if path == "/api/scan":
            _log_event("scan", "Varredura executada", self.client_address[0])
            target = data.get("target", "127.0.0.1")
            ports = data.get("ports", [22, 80, 443, 8080, 8081])[:20]
            open_ports = []
            for port in ports:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(0.5)
                    if sock.connect_ex((target, int(port))) == 0:
                        open_ports.append(int(port))

            tg = None
            if open_ports:
                msg = (
                    f"APS IRON-SHIELD - VARREDURA\n"
                    f"Alvo: {target}\n"
                    f"Portas abertas: {', '.join(map(str, open_ports))}"
                )
                tg = send_telegram_alert(msg)

            self._send_json(200, {
                "target": target,
                "scanned_ports": ports,
                "open_ports": open_ports,
                "telegram": tg,
            })
            return

        self._send_json(404, {"error": "Rota não encontrada"})


if __name__ == "__main__":
    port = int(os.getenv("PORT", 8081))
    server = HTTPServer(("0.0.0.0", port), IronShieldHandler)
    print(f"APS IRON-SHIELD rodando em http://127.0.0.1:{port}")
    server.serve_forever()
