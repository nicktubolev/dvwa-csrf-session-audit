"""Спільні фікстури регресійних тестів РГР (варіант 16).

Тести звертаються ЛИШЕ до локального стенда 127.0.0.1:8081.
Облікові дані — стандартні навчальні значення DVWA, задаються змінними середовища.
"""
import os
import re

import pytest
import requests

BASE = os.environ.get("DVWA_BASE", "http://127.0.0.1:8081")
USER = os.environ.get("DVWA_USER", "admin")
PASS = os.environ.get("DVWA_PASS", "password")  # навчальний пароль DVWA за замовчуванням
TOKEN_RE = re.compile(r"name='user_token' value='([0-9a-f]+)'")

assert BASE.startswith("http://127.0.0.1"), "тести дозволено запускати лише проти локального стенда"


def get_token(s: requests.Session, path: str) -> str:
    m = TOKEN_RE.search(s.get(f"{BASE}/{path}", timeout=5).text)
    return m.group(1) if m else ""


def login(level: str, password: str = PASS, session: requests.Session | None = None) -> requests.Session:
    s = session or requests.Session()
    s.cookies.set("security", level, domain="127.0.0.1", path="/")
    tok = get_token(s, "login.php")
    s.post(f"{BASE}/login.php", data={"username": USER, "password": password,
                                      "Login": "Login", "user_token": tok},
           timeout=5, allow_redirects=True)
    return s


def is_logged_in(s: requests.Session) -> bool:
    r = s.get(f"{BASE}/index.php", timeout=5, allow_redirects=False)
    return r.status_code == 200


@pytest.fixture(autouse=True)
def reset_db():
    """Перед кожним тестом відновлює БД стенда (паролі користувачів за замовчуванням)."""
    s = requests.Session()
    tok = get_token(s, "setup.php")
    s.post(f"{BASE}/setup.php", data={"create_db": "Create / Reset Database", "user_token": tok}, timeout=30)
    yield
