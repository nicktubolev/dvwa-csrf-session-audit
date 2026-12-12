"""Регресійні тести РГР, варіант 16 (DVWA, профіль «CSRF та керування сесіями»).

Кожен тест відтворює корисне навантаження підтвердженої вразливості й перевіряє,
що вона НЕ спрацьовує. На вразливому коді тести червоні, на виправленому — зелені.
"""
import hashlib
import re
import time

import pytest
import requests

from conftest import BASE, PASS, is_logged_in, login

NEW_PASS = "Pwned-by-CSRF-16"


def set_cookie(r, name: str) -> tuple[str, str]:
    """Повертає (значення, повний заголовок) cookie з Set-Cookie відповіді."""
    for h in r.raw.headers.getlist("Set-Cookie"):
        if h.startswith(name + "="):
            return h.split(";", 1)[0].split("=", 1)[1], h
    return "", ""


def password_was_changed() -> bool:
    """Пароль змінено, якщо вхід із новим паролем успішний, а зі старим — ні."""
    return is_logged_in(login("low", NEW_PASS)) and not is_logged_in(login("low", PASS))


def csrf_url() -> str:
    return (f"{BASE}/vulnerabilities/csrf/?password_new={NEW_PASS}"
            f"&password_conf={NEW_PASS}&Change=Change")


# V-01 — CWE-352: зміна пароля GET-запитом без анти-CSRF токена
def test_v01_csrf_password_change_requires_token():
    s = login("low")
    s.get(csrf_url(), timeout=5)
    assert not password_was_changed(), "пароль змінено запитом без анти-CSRF токена"


# V-02 — CWE-293: обхід перевірки Referer підрядком імені сервера
def test_v02_csrf_referer_substring_bypass():
    s = login("medium")
    s.get(csrf_url(), headers={"Referer": "http://attacker.example/127.0.0.1.html"}, timeout=5)
    assert not password_was_changed(), "перевірку Referer обійдено сторінкою зловмисника"


# V-03 — CWE-384: фіксація сесії під час входу
def test_v03_session_id_regenerated_on_login():
    fixed = "fixedbyattacker0000000016a"  # 26 символів, як у PHP
    victim = requests.Session()
    victim.cookies.set("PHPSESSID", fixed, domain="127.0.0.1", path="/")
    login("low", session=victim)
    assert is_logged_in(victim)
    attacker = requests.Session()
    attacker.cookies.set("PHPSESSID", fixed, domain="127.0.0.1", path="/")
    attacker.cookies.set("security", "low", domain="127.0.0.1", path="/")
    assert not is_logged_in(attacker), "зловмисник автентифікований фіксованим ідентифікатором"


# V-04 — CWE-330/341: передбачуваний ідентифікатор dvwaSession
@pytest.mark.parametrize("level", ["low", "medium", "high"])
def test_v04_weak_session_id_unpredictable(level):
    s = login(level)
    values = []
    for _ in range(3):
        before = int(time.time())
        r = s.post(f"{BASE}/vulnerabilities/weak_id/", timeout=5)
        value, header = set_cookie(r, "dvwaSession")
        values.append(value)
    small_md5 = {hashlib.md5(str(i).encode()).hexdigest() for i in range(1, 1000)}
    for v in values:
        assert len(v) >= 32 and re.fullmatch(r"[0-9a-f]+", v), f"короткий/нецифровий id: {v!r}"
        assert v not in small_md5, "id є md5 від лічильника"
        assert not (v.isdigit() and abs(int(v) - before) < 10), "id дорівнює поточному часу"
    assert len(set(values)) == len(values)
    assert "httponly" in header.lower(), "cookie dvwaSession без HttpOnly"


# V-05а — CWE-1004/1275: атрибути cookie сесії
def test_v05_session_cookie_flags():
    s = requests.Session()
    s.cookies.set("security", "low", domain="127.0.0.1", path="/")
    r = s.get(f"{BASE}/login.php", timeout=5)
    _, cookie = set_cookie(r, "PHPSESSID")
    assert cookie, "сервер не видав PHPSESSID"
    assert "httponly" in cookie.lower(), "PHPSESSID без HttpOnly"
    assert re.search(r"samesite=(lax|strict)", cookie, re.I), "PHPSESSID без SameSite"


# V-05б — CWE-613: вихід із системи має знищувати сесію
def test_v05_logout_invalidates_session():
    s = login("low")
    old = [c.value for c in s.cookies if c.name == "PHPSESSID"][-1]
    s.get(f"{BASE}/logout.php", timeout=5)
    replay = requests.Session()
    replay.cookies.set("PHPSESSID", old, domain="127.0.0.1", path="/")
    replay.cookies.set("security", "low", domain="127.0.0.1", path="/")
    r = replay.get(f"{BASE}/login.php", timeout=5)
    new, _ = set_cookie(r, "PHPSESSID")
    assert new and new != old, "старий ідентифікатор сесії лишився дійсним після виходу"


# Функціональний контроль: штатна зміна пароля через форму працює
@pytest.mark.parametrize("level", ["low", "medium"])
def test_functional_legit_password_change(level):
    from conftest import get_token
    s = login(level)
    tok = get_token(s, "vulnerabilities/csrf/")
    r = s.get(f"{BASE}/vulnerabilities/csrf/", timeout=5, params={
        "password_current": PASS, "password_new": NEW_PASS, "password_conf": NEW_PASS,
        "Change": "Change", "user_token": tok})
    assert "Password Changed" in r.text
    assert password_was_changed()
