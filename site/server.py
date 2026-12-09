"""Сервер для сайта Cyberpunk: отдаёт страницу и API регистрации/входа через users.db.

Запуск:  python3 server.py  -> откройте http://localhost:8000
Нужен только стандартный Python 3, сторонние пакеты не требуются.
"""
import json
import sqlite3
from datetime import timedelta
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import db

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
HOST, PORT = "127.0.0.1", 8000
COOKIE_NAME = "cp_session"
MAX_BODY = 16 * 1024


def public_user(row: sqlite3.Row) -> dict:
    return {"login": row["login"], "email": row["email"], "created": row["created_at"]}


class Handler(BaseHTTPRequestHandler):
    server_version = "CyberpunkAuth/1.0"

    # ----- helpers -----
    def _send(self, status: int, payload=None, headers=None, body: bytes | None = None,
              content_type: str = "application/json; charset=utf-8"):
        data = body if body is not None else json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _error(self, status: int, message: str, headers=None):
        self._send(status, {"error": message}, headers)

    def _read_json(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            return None
        if length <= 0 or length > MAX_BODY:
            return None
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def _token(self) -> str | None:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            return None
        morsel = cookie.get(COOKIE_NAME)
        return morsel.value if morsel else None

    def _session_cookie(self, token: str) -> dict:
        max_age = int(timedelta(days=7).total_seconds())
        return {"Set-Cookie": f"{COOKIE_NAME}={token}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Strict"}

    def _clear_cookie(self) -> dict:
        return {"Set-Cookie": f"{COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"}

    def _conn(self) -> sqlite3.Connection:
        return db.connect()

    def log_message(self, fmt, *args):  # тише в консоли
        pass

    # ----- routes -----
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/me":
            return self._api_me()
        if path in ("/", "/index.html"):
            page = STATIC_DIR / "index.html"
            return self._send(HTTPStatus.OK, body=page.read_bytes(), content_type="text/html; charset=utf-8")
        self._error(HTTPStatus.NOT_FOUND, "Не найдено")

    def do_POST(self):
        routes = {
            "/api/register": self._api_register,
            "/api/login": self._api_login,
            "/api/logout": self._api_logout,
        }
        handler = routes.get(self.path.split("?", 1)[0])
        if handler is None:
            return self._error(HTTPStatus.NOT_FOUND, "Не найдено")
        handler()

    def _api_me(self):
        token = self._token()
        if not token:
            return self._error(HTTPStatus.UNAUTHORIZED, "Не авторизован")
        with self._conn() as conn:
            row = db.get_user_by_session(conn, token)
        if row is None:
            return self._error(HTTPStatus.UNAUTHORIZED, "Сессия истекла", self._clear_cookie())
        self._send(HTTPStatus.OK, {"user": public_user(row)})

    def _api_register(self):
        body = self._read_json()
        if body is None:
            return self._error(HTTPStatus.BAD_REQUEST, "Некорректный запрос")
        login = str(body.get("login", ""))
        email = str(body.get("email", ""))
        password = str(body.get("password", ""))
        try:
            with self._conn() as conn:
                user_id = db.register_user(conn, login, email, password)
                token = db.create_session(conn, user_id)
                row = db.get_user_by_session(conn, token)
        except db.DBError as exc:
            return self._error(HTTPStatus.BAD_REQUEST, str(exc))
        self._send(HTTPStatus.CREATED, {"user": public_user(row)}, self._session_cookie(token))

    def _api_login(self):
        body = self._read_json()
        if body is None:
            return self._error(HTTPStatus.BAD_REQUEST, "Некорректный запрос")
        identifier = str(body.get("identifier", "")).strip()
        password = str(body.get("password", ""))
        if not identifier or not password:
            return self._error(HTTPStatus.BAD_REQUEST, "Заполните все поля")
        with self._conn() as conn:
            row = db.authenticate(conn, identifier, password)
            if row is None:
                return self._error(HTTPStatus.UNAUTHORIZED, "Доступ запрещён: неверный ник/email или пароль")
            token = db.create_session(conn, row["id"])
        self._send(HTTPStatus.OK, {"user": public_user(row)}, self._session_cookie(token))

    def _api_logout(self):
        token = self._token()
        if token:
            with self._conn() as conn:
                db.delete_session(conn, token)
        self._send(HTTPStatus.OK, {"ok": True}, self._clear_cookie())


if __name__ == "__main__":
    db.init_db()
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"Сервер запущен: http://{HOST}:{PORT}  (Ctrl+C — остановить)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nОстановлен")
