"""Automated security regression test suite for RGR Variant 23 (DVWA).

Verifies root-cause fixes for all five confirmed vulnerabilities (V-01..V-05)
and ensures legitimate functionality (login, security level switching, IPv4 ping)
remains intact without regressions.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest
import requests

BASE_URL = os.environ.get("DVWA_BASE_URL", "http://127.0.0.1:4280")
ADMIN_USER = "admin"
ADMIN_PASS = os.environ.get("DVWA_ADMIN_PASSWORD", "")
if not ADMIN_PASS:
    raise RuntimeError(
        "DVWA_ADMIN_PASSWORD environment variable must be set before running tests (no hardcoded credentials)."
    )
REPO_ROOT = Path(__file__).resolve().parent.parent

TOKEN_RE = re.compile(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-fA-F]+)['\"]")
BCRYPT_RE = re.compile(r"^\$2[aby]\$12\$[./A-Za-z0-9]{53}$")
SECURITY_LEVELS = ["low", "medium", "high", "impossible"]


def extract_token(html: str) -> str:
    match = TOKEN_RE.search(html)
    assert match is not None, "Expected hidden anti-CSRF user_token field in HTML form"
    return match.group(1)


def get_set_cookie_headers(resp: requests.Response) -> list[str]:
    raw_headers = getattr(resp.raw, "headers", None)
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        return list(raw_headers.getlist("Set-Cookie"))
    hdr = resp.headers.get("Set-Cookie")
    return [hdr] if hdr else []


def create_authenticated_session(level: str = "low") -> requests.Session:
    s = requests.Session()
    r_get = s.get(f"{BASE_URL}/login.php", timeout=10)
    assert r_get.status_code == 200
    token = extract_token(r_get.text)

    r_post = s.post(
        f"{BASE_URL}/login.php",
        data={
            "username": ADMIN_USER,
            "password": ADMIN_PASS,
            "Login": "Login",
            "user_token": token,
        },
        allow_redirects=True,
        timeout=10,
    )
    assert r_post.status_code == 200
    assert "You have logged in as 'admin'" in r_post.text or "Welcome to Damn Vulnerable Web Application" in r_post.text

    # Switch to requested DVWA security level via official form
    r_sec_get = s.get(f"{BASE_URL}/security.php", timeout=10)
    assert r_sec_get.status_code == 200
    sec_token = extract_token(r_sec_get.text)
    r_sec_post = s.post(
        f"{BASE_URL}/security.php",
        data={
            "security": level,
            "seclev_submit": "Submit",
            "user_token": sec_token,
        },
        allow_redirects=True,
        timeout=10,
    )
    assert r_sec_post.status_code == 200
    assert f"Security level set to {level}" in r_sec_post.text
    return s


# ---------------------------------------------------------------------------
# V-01 & V-02 (CWE-78, CWE-184): Strict IPv4 whitelist + shell-less proc_open
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("level", SECURITY_LEVELS)
def test_v01_v02_valid_ipv4_ping_succeeds(level: str) -> None:
    """Positive functional test: valid loopback IPv4 executes ping via proc_open."""
    s = create_authenticated_session(level)
    r_form = s.get(f"{BASE_URL}/vulnerabilities/exec/", timeout=10)
    assert r_form.status_code == 200
    token = extract_token(r_form.text)

    r_ping = s.post(
        f"{BASE_URL}/vulnerabilities/exec/",
        data={"ip": "127.0.0.1", "Submit": "Submit", "user_token": token},
        timeout=20,
    )
    assert r_ping.status_code == 200
    assert "ERROR: You have entered an invalid IP." not in r_ping.text
    assert "4 packets transmitted" in r_ping.text
    assert "127.0.0.1" in r_ping.text


@pytest.mark.parametrize("level", SECURITY_LEVELS)
@pytest.mark.parametrize(
    "malformed_ip",
    [
        "",
        "not-an-ip",
        "999.999.999.999",
        "127.0.0.1 extra",
        "127.0.0.1;invalid",
        "127.0.0.1|invalid",
        "127.0.0.1&invalid",
        "127.0.0.1`invalid`",
        "127.0.0.1$(invalid)",
        "127.0.0.1\n127.0.0.2",
        "::1",
    ],
)
def test_v01_v02_malformed_ip_inputs_rejected(level: str, malformed_ip: str) -> None:
    """Security regression: every non-IPv4 input is rejected before process launch."""
    s = create_authenticated_session(level)
    r_form = s.get(f"{BASE_URL}/vulnerabilities/exec/", timeout=10)
    token = extract_token(r_form.text)

    r_resp = s.post(
        f"{BASE_URL}/vulnerabilities/exec/",
        data={"ip": malformed_ip, "Submit": "Submit", "user_token": token},
        timeout=10,
    )
    assert r_resp.status_code == 200
    assert "ERROR: You have entered an invalid IP." in r_resp.text
    assert "packets transmitted" not in r_resp.text


def test_v01_v02_exec_sources_have_no_shell_exec_or_blacklists() -> None:
    """Static regression: exec sources use FILTER_VALIDATE_IP + proc_open, never shell_exec."""
    exec_dir = REPO_ROOT / "dvwa" / "vulnerabilities" / "exec" / "source"
    for fname in ("low.php", "medium.php", "high.php", "impossible.php", "safe_ping.php"):
        content = (exec_dir / fname).read_text(encoding="utf-8")
        assert "shell_exec(" not in content, f"Forbidden shell_exec() found in {fname}"
        assert "$substitutions" not in content, f"Legacy blacklist found in {fname}"

    safe_ping = (exec_dir / "safe_ping.php").read_text(encoding="utf-8")
    assert "FILTER_VALIDATE_IP" in safe_ping
    assert "FILTER_FLAG_IPV4" in safe_ping
    assert "proc_open(" in safe_ping
    assert "stream_select(" in safe_ping
    assert "proc_terminate(" in safe_ping


# ---------------------------------------------------------------------------
# V-03 (CWE-798, CWE-530): No hardcoded DB secrets & blocked .bak / config/
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "path",
    [
        "/config/config.inc.php.bak",
        "/config/config.inc.php",
        "/config/config.inc.php.dist",
        "/config/",
    ],
)
def test_v03_config_and_backup_endpoints_blocked(path: str) -> None:
    """Security regression: reverse proxy and Apache deny HTTP access to /config/ and .bak."""
    r = requests.get(f"{BASE_URL}{path}", timeout=10, allow_redirects=False)
    assert r.status_code in (403, 404), f"Expected 403/404 for {path}, got {r.status_code}"
    assert "db_password" not in r.text
    assert "$_DVWA" not in r.text


def test_v03_no_hardcoded_db_secret_or_bak_file() -> None:
    """Security regression: .bak does not exist on disk and config/compose contain no hardcoded password."""
    bak_file = REPO_ROOT / "dvwa" / "config" / "config.inc.php.bak"
    assert not bak_file.exists(), "Stale config.inc.php.bak must not exist"

    for rel in (
        "dvwa/config/config.inc.php",
        "dvwa/config/config.inc.php.dist",
        "docker-compose.yml",
        "dvwa/compose.yml",
    ):
        txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert ("p@ss" + "w0rd") not in txt, f"Hardcoded DB password found in {rel}"

    for rel in (
        "dvwa/dvwa/includes/DBMS/MySQL.php",
        "tests/test_security_regressions.py",
    ):
        txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert ("Rgr23_" + "Admin") not in txt, f"Hardcoded admin password found in {rel}"


# ---------------------------------------------------------------------------
# V-04 (CWE-352, CWE-384, CWE-1004, CWE-330): CSRF, Session & Cookie Flags
# ---------------------------------------------------------------------------

def test_v04_session_regeneration_and_cookie_flags_on_low_level() -> None:
    """Security regression: PHPSESSID rotates on login and carries HttpOnly + SameSite=Strict."""
    s = requests.Session()
    r_get = s.get(f"{BASE_URL}/login.php", timeout=10)
    assert r_get.status_code == 200

    pre_login_sid = s.cookies.get("PHPSESSID")
    assert pre_login_sid, "Initial PHPSESSID must be issued"

    init_cookies = [h for h in get_set_cookie_headers(r_get) if h.startswith("PHPSESSID=")]
    assert init_cookies, "Set-Cookie for PHPSESSID expected on initial GET"
    assert "httponly" in init_cookies[-1].lower()
    assert "samesite=strict" in init_cookies[-1].lower()

    token = extract_token(r_get.text)
    r_post = s.post(
        f"{BASE_URL}/login.php",
        data={
            "username": ADMIN_USER,
            "password": ADMIN_PASS,
            "Login": "Login",
            "user_token": token,
        },
        allow_redirects=False,
        timeout=10,
    )
    assert r_post.status_code == 302
    assert r_post.headers.get("Location", "").endswith("index.php")

    post_cookies = [h for h in get_set_cookie_headers(r_post) if h.startswith("PHPSESSID=")]
    assert post_cookies, "Set-Cookie for regenerated PHPSESSID expected on POST /login.php"
    assert "httponly" in post_cookies[-1].lower()
    assert "samesite=strict" in post_cookies[-1].lower()

    post_login_sid = s.cookies.get("PHPSESSID")
    assert post_login_sid != pre_login_sid, "Session Fixation regression: PHPSESSID did not rotate after login"


@pytest.mark.parametrize("level", SECURITY_LEVELS)
def test_v04_exec_enforces_csprng_csrf_token_all_levels(level: str) -> None:
    """Security regression: exec emits 256-bit CSPRNG token and rejects missing/invalid tokens."""
    s = create_authenticated_session(level)
    r1 = s.get(f"{BASE_URL}/vulnerabilities/exec/", timeout=10)
    t1 = extract_token(r1.text)
    assert len(t1) == 64, f"Expected 64-hex CSPRNG token (random_bytes(32)), got length {len(t1)}"

    r2 = s.get(f"{BASE_URL}/vulnerabilities/exec/", timeout=10)
    t2 = extract_token(r2.text)
    assert len(t2) == 64
    assert t1 != t2, "Consecutive CSRF tokens must be unique"

    # Request without user_token must be rejected via 302 redirect
    r_missing = s.post(
        f"{BASE_URL}/vulnerabilities/exec/",
        data={"ip": "127.0.0.1", "Submit": "Submit"},
        allow_redirects=False,
        timeout=10,
    )
    assert r_missing.status_code == 302
    assert "packets transmitted" not in r_missing.text

    # Request with forged user_token must also be rejected
    r_forged = s.post(
        f"{BASE_URL}/vulnerabilities/exec/",
        data={"ip": "127.0.0.1", "Submit": "Submit", "user_token": "0" * 64},
        allow_redirects=True,
        timeout=10,
    )
    assert "CSRF token is incorrect" in r_forged.text
    assert "packets transmitted" not in r_forged.text


# ---------------------------------------------------------------------------
# V-05 (CWE-916, CWE-521): Salted bcrypt password hashing & strong credentials
# ---------------------------------------------------------------------------

def test_v05_legacy_weak_password_rejected_and_new_password_accepted() -> None:
    """Security regression: legacy weak password 'password' fails; strong bcrypt password logs in."""
    s = requests.Session()
    r_get = s.get(f"{BASE_URL}/login.php", timeout=10)
    token = extract_token(r_get.text)

    r_fail = s.post(
        f"{BASE_URL}/login.php",
        data={"username": ADMIN_USER, "password": "password", "Login": "Login", "user_token": token},
        allow_redirects=True,
        timeout=10,
    )
    assert "Login failed" in r_fail.text

    # Valid new synthetic password succeeds
    s_ok = create_authenticated_session("low")
    r_idx = s_ok.get(f"{BASE_URL}/index.php", timeout=10)
    assert "Welcome to Damn Vulnerable Web Application" in r_idx.text


def test_v05_mariadb_users_table_stores_unique_salted_bcrypt_hashes() -> None:
    """Security regression: MariaDB users table contains only unique 60-char salted bcrypt hashes."""
    cmd = [
        "docker", "exec", "rgr23_dvwa_db",
        "sh", "-c",
        'mariadb -N -B -u dvwa -p"$MYSQL_PASSWORD" dvwa -e "SELECT user, password FROM users ORDER BY user_id;"',
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=15)
    rows = [line.split("\t") for line in proc.stdout.strip().splitlines() if line.strip()]
    assert len(rows) == 5, f"Expected 5 synthetic user accounts, got {len(rows)}"

    hashes = []
    for username, pwd_hash in rows:
        assert len(pwd_hash) == 60, f"User {username}: expected 60-char bcrypt hash, got len={len(pwd_hash)}"
        assert BCRYPT_RE.match(pwd_hash), f"User {username}: hash does not match salted bcrypt format: {pwd_hash}"
        hashes.append(pwd_hash)

    assert len(set(hashes)) == len(hashes), "Duplicate password hashes found (salt missing or reused)"
