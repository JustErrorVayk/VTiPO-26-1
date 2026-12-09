"""Работа с SQLite-базой пользователей для сайта Cyberpunk.

Пароли хешируются PBKDF2-HMAC-SHA256 с уникальной солью.
"""
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "users.db"
SCHEMA_PATH = BASE_DIR / "schema.sql"
PBKDF2_ITERATIONS = 310_000
SESSION_TTL = timedelta(days=7)

LOGIN_RE = re.compile(r"^[A-Za-z0-9_]{3,16}$")
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")


class DBError(Exception):
    """Ошибка бизнес-логики (невалидные данные, занятый ник и т.п.)."""


def connect(path: Path | str = DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(path: Path | str = DB_PATH) -> None:
    with connect(path) as conn:
        conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))


def _hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ITERATIONS
    ).hex()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def register_user(conn: sqlite3.Connection, login: str, email: str, password: str) -> int:
    login = login.strip()
    email = email.strip().lower()

    if not LOGIN_RE.match(login):
        raise DBError("Ник: 3–16 символов, латиница, цифры и _")
    if not EMAIL_RE.match(email):
        raise DBError("Некорректный email")
    if len(password) < 8:
        raise DBError("Пароль должен быть не короче 8 символов")

    salt = os.urandom(16).hex()
    pass_hash = _hash_password(password, salt)
    try:
        cur = conn.execute(
            "INSERT INTO users (login, email, salt, pass_hash) VALUES (?, ?, ?, ?)",
            (login, email, salt, pass_hash),
        )
    except sqlite3.IntegrityError as exc:
        msg = str(exc)
        if "login" in msg:
            raise DBError("Этот ник уже занят") from exc
        if "email" in msg:
            raise DBError("Этот email уже зарегистрирован") from exc
        raise DBError("Не удалось создать пользователя") from exc
    conn.commit()
    return cur.lastrowid


def authenticate(conn: sqlite3.Connection, identifier: str, password: str) -> sqlite3.Row | None:
    """Возвращает пользователя по нику или email, если пароль верный."""
    identifier = identifier.strip()
    row = conn.execute(
        "SELECT * FROM users WHERE login = ? OR email = ?",
        (identifier, identifier.lower()),
    ).fetchone()
    if row is None:
        return None
    candidate = _hash_password(password, row["salt"])
    return row if hmac.compare_digest(candidate, row["pass_hash"]) else None


def create_session(conn: sqlite3.Connection, user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)",
        (token, user_id, _iso(_now() + SESSION_TTL)),
    )
    conn.commit()
    return token


def get_user_by_session(conn: sqlite3.Connection, token: str) -> sqlite3.Row | None:
    return conn.execute(
        """SELECT u.* FROM sessions s
           JOIN users u ON u.id = s.user_id
           WHERE s.token = ? AND s.expires_at > ?""",
        (token, _iso(_now())),
    ).fetchone()


def delete_session(conn: sqlite3.Connection, token: str) -> None:
    conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
    conn.commit()


if __name__ == "__main__":
    init_db()
    print(f"База готова: {DB_PATH}")
