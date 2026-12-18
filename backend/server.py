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


# === APS IRON-SHIELD UPGRADE (4 CAMADAS) ===
import os as _os_up
import sqlite3 as _sq_up
import hashlib as _hl_up
import time as _tm_up
import json as _js_up
import datetime as _dt_up
from urllib.parse import urlparse as _up_up, parse_qs as _pq_up
from pathlib import Path as _Pt_up

_BASE_DIR_UP = _Pt_up(__file__).resolve().parent.parent
_DATA_DIR_UP = _BASE_DIR_UP / "data"
_DATA_DIR_UP.mkdir(parents=True, exist_ok=True)
_DB_PATH_UP = _DATA_DIR_UP / "iron_shield.db"
_JSONL_PATH_UP = _DATA_DIR_UP / "events.jsonl"
_DEDUP_CACHE_UP = {}
_DEDUP_WINDOW_SEC = int(_os_up.getenv("ALERT_DEDUP_SECONDS", "60"))
_API_KEY_UP = _os_up.getenv("IRON_SHIELD_API_KEY", "").strip()

def _init_db_up():
    with _sq_up.connect(_DB_PATH_UP) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                kind TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                details TEXT NOT NULL,
                plan_tier TEXT NOT NULL DEFAULT 'mvp'
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_sev ON events(severity)")
        conn.commit()

def _record_event_up(kind, title, details="", source_ip="unknown", severity="info", plan_tier="mvp"):
    _init_db_up()
    now_dt = _dt_up.datetime.now()
    ts_str = now_dt.strftime("%d/%m/%Y %H:%M:%S")
    epoch_int = int(_tm_up.time())
    sev_clean = str(severity or "info").lower()
    if sev_clean not in ("info", "low", "medium", "high", "critical"):
        sev_clean = "info"
    entry = {
        "ts": ts_str,
        "epoch": epoch_int,
        "kind": str(kind),
        "severity": sev_clean,
        "title": str(title),
        "source_ip": str(source_ip),
        "details": str(details),
        "plan_tier": str(plan_tier or "mvp"),
    }
    with _sq_up.connect(_DB_PATH_UP) as conn:
        cur = conn.execute(
            "INSERT INTO events (ts, epoch, kind, severity, title, source_ip, details, plan_tier) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (entry["ts"], entry["epoch"], entry["kind"], entry["severity"], entry["title"], entry["source_ip"], entry["details"], entry["plan_tier"]),
        )
        entry["id"] = cur.lastrowid
        conn.commit()
    try:
        with _JSONL_PATH_UP.open("a", encoding="utf-8") as f:
            f.write(_js_up.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass
    return entry

def _should_dedup_alert_up(title, severity, details):
    now = _tm_up.time()
    raw = f"{title}|{severity}|{details}".encode("utf-8")
    digest = _hl_up.sha256(raw).hexdigest()
    prev = _DEDUP_CACHE_UP.get(digest, 0)
    if (now - prev) < _DEDUP_WINDOW_SEC:
        return True, int(_DEDUP_WINDOW_SEC - (now - prev))
    _DEDUP_CACHE_UP[digest] = now
    return False, 0

def _query_events_up(kind="", severity="", q="", limit=50):
    _init_db_up()
    try:
        lim = max(1, min(int(limit), 500))
    except Exception:
        lim = 50
    clauses = []
    params = []
    if kind:
        clauses.append("kind = ?")
        params.append(kind)
    if severity:
        clauses.append("severity = ?")
        params.append(severity.lower())
    if q:
        clauses.append("(LOWER(title) LIKE ? OR LOWER(details) LIKE ? OR LOWER(source_ip) LIKE ?)")
        like = f"%{q.lower()}%"
        params.extend([like, like, like])
    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = f"SELECT id, ts, epoch, kind, severity, title, source_ip, details, plan_tier FROM events {where_sql} ORDER BY id DESC LIMIT ?"
    params.append(lim)
    with _sq_up.connect(_DB_PATH_UP) as conn:
        conn.row_factory = _sq_up.Row
        rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
        total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        by_kind = {r[0]: r[1] for r in conn.execute("SELECT kind, COUNT(*) FROM events GROUP BY kind").fetchall()}
        by_sev = {r[0]: r[1] for r in conn.execute("SELECT severity, COUNT(*) FROM events GROUP BY severity").fetchall()}
    return rows, {"total_events": total, "by_kind": by_kind, "by_sev": by_sev, "dedup_window_sec": _DEDUP_WINDOW_SEC, "auth_enabled": bool(_API_KEY_UP)}

def _authorized_up(handler):
    if not _API_KEY_UP:
        return True
    provided = (handler.headers.get("X-API-Key") or "").strip()
    auth_hdr = (handler.headers.get("Authorization") or "").strip()
    if auth_hdr.lower().startswith("bearer "):
        provided = auth_hdr[7:].strip()
    return provided == _API_KEY_UP
# === FIM BLOCO UPGRADE ===

class IronShieldHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-API-Key")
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
        _parsed_up = _up_up(self.path)
        if _parsed_up.path == "/api/logs":
            _qs = _pq_up(_parsed_up.query)
            _rows, _ = _query_events_up(
                kind=(_qs.get("kind", [""])[0]).strip(),
                severity=(_qs.get("severity", [""])[0]).strip(),
                q=(_qs.get("q", [""])[0]).strip(),
                limit=(_qs.get("limit", ["50"])[0]).strip(),
            )
            self._send_json(200, {"ok": True, "count": len(_rows), "events": _rows})
            return
        if _parsed_up.path == "/api/stats":
            _, _stats = _query_events_up(limit=1)
            self._send_json(200, {"ok": True, "stats": _stats})
            return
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
        if not _authorized_up(self):
            self._send_json(401, {"ok": False, "error": "Unauthorized: invalid or missing API key"})
            return
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            self._send_json(400, {"error": "JSON inválido"})
            return

        if path == "/api/alert":
            _dedup, _rem = _should_dedup_alert_up("Alerta enviado", "info", self.client_address[0]); _record_event_up("alert", "Alerta enviado", details=f"ip={self.client_address[0]} dedup_suppressed={_dedup} remaining_sec={_rem}", source_ip=self.client_address[0], severity="medium" if not _dedup else "info")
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
            _record_event_up("scan", "Varredura executada", details=f"ip={self.client_address[0]}", source_ip=self.client_address[0], severity="info")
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


# === APS IRON-SHIELD HARDENING PATCH ===
import hmac
import time
from collections import defaultdict, deque

ALLOWED_ORIGINS = {
    "https://aps-next-app.surge.sh",
}
MAX_BODY_BYTES = 65536
RATE_LIMIT_MAX = 20
RATE_LIMIT_WINDOW_SEC = 60
_RATE_BUCKETS = defaultdict(deque)

def _client_ip(handler):
    xff = handler.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()
    return handler.client_address[0] if handler.client_address else "unknown"

def _allow_rate(ip: str) -> bool:
    now = time.monotonic()
    q = _RATE_BUCKETS[ip]
    while q and (now - q[0]) > RATE_LIMIT_WINDOW_SEC:
        q.popleft()
    if len(q) >= RATE_LIMIT_MAX:
        return False
    q.append(now)
    return True

def _constant_time_key_ok(provided: str, expected: str) -> bool:
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))

def _apply_cors_and_headers(handler, status_code: int, extra_headers: dict | None = None):
    origin = handler.headers.get("Origin", "")
    if origin in ALLOWED_ORIGINS:
        handler.send_header("Access-Control-Allow-Origin", origin)
        handler.send_header("Vary", "Origin")
    handler.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
    handler.send_header("Access-Control-Allow-Headers", "Content-Type, X-API-Key")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Referrer-Policy", "no-referrer")
    if extra_headers:
        for k, v in extra_headers.items():
            handler.send_header(k, v)
