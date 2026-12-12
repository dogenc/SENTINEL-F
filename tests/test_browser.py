import sqlite3
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from engines.analyzers.browser import BrowserAnalyzer

UTC = timezone.utc


def _ctx(path):
    return SimpleNamespace(subtype="sqlite", path=str(path))


def _chrome_us(moment):
    return int((moment - datetime(1601, 1, 1, tzinfo=UTC)).total_seconds() * 1_000_000)


def _firefox_us(moment):
    return int(moment.timestamp() * 1_000_000)


def test_chromium_history_download_and_login(tmp_path):
    db = tmp_path / "History"
    con = sqlite3.connect(db)
    try:
        con.executescript("""
            CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT,
                               visit_count INTEGER, last_visit_time INTEGER);
            CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);
            CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, tab_url TEXT,
                                    total_bytes INTEGER, start_time INTEGER, state INTEGER);
            CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB);
        """)
        when = datetime(2024, 5, 6, 7, 8, 9, tzinfo=UTC)
        url = "http://192.0.2.10/invoice.exe?x=" + "a" * 350
        con.execute("INSERT INTO urls VALUES (1, ?, ?, 3, ?)", (url, "Rechnung", _chrome_us(when)))
        con.execute("INSERT INTO downloads VALUES (1, ?, ?, 1234, ?, 1)",
                    (r"C:\Users\Public\Downloads\invoice.exe", url, _chrome_us(when)))
        con.execute("INSERT INTO logins VALUES ('https://example.test', 'user', X'736563726574')")
        con.commit()
    finally:
        con.close()

    analyzer = BrowserAnalyzer()
    assert analyzer.applies(_ctx(db))
    result = analyzer.run(_ctx(db))
    data = result["data"]
    assert data["browser"].startswith("Chromium")
    assert data["history_count"] == 1
    assert data["downloads_count"] == 1
    assert data["history"][0]["time"] == "2024-05-06T07:08:09Z"
    assert data["history"][0]["visits"] == 3
    assert data["credential_store"] is True
    assert data["downloads"][0]["bytes"] == 1234
    codes = [f["code"] for f in result["findings"]]
    assert "browser_suspicious_url" in codes
    assert "browser_download_executable" in codes
    assert "browser_credentials_store" in codes
    download = next(f for f in result["findings"] if f["code"] == "browser_download_executable")
    assert download["severity"] == "CRIT"
    assert len(download["desc"]) <= 200
    # Passwortwert darf nirgends auftauchen
    assert "736563726574" not in str(data) and "secret" not in str(data)


def test_firefox_history_and_download(tmp_path):
    db = tmp_path / "places.sqlite"
    con = sqlite3.connect(db)
    try:
        con.executescript("""
            CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT,
                                     visit_count INTEGER, last_visit_date INTEGER);
            CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER);
            CREATE TABLE moz_downloads (id INTEGER PRIMARY KEY, target TEXT, source TEXT,
                                        startTime INTEGER, maxBytes INTEGER, currBytes INTEGER);
        """)
        when = datetime(2023, 11, 12, 13, 14, 15, tzinfo=UTC)
        con.execute("INSERT INTO moz_places VALUES (1, ?, ?, 2, ?)",
                    ("http://xn--e1afmkfd.example/file", "Punycode", _firefox_us(when)))
        con.execute("INSERT INTO moz_historyvisits VALUES (1, 1, ?)", (_firefox_us(when),))
        con.execute("INSERT INTO moz_downloads VALUES (1, ?, ?, ?, 999, 100)",
                    (r"C:\tools\update.exe", "http://xn--e1afmkfd.example/file", _firefox_us(when)))
        con.commit()
    finally:
        con.close()

    analyzer = BrowserAnalyzer()
    assert analyzer.applies(_ctx(db))
    result = analyzer.run(_ctx(db))
    data = result["data"]
    assert data["browser"] == "Firefox"
    assert data["history"][0]["time"] == "2023-11-12T13:14:15Z"
    assert data["downloads_count"] == 1
    assert data["downloads"][0]["path"].endswith("update.exe")
    assert data["downloads"][0]["bytes"] == 999
    codes = [f["code"] for f in result["findings"]]
    assert "browser_suspicious_url" in codes
    download = next(f for f in result["findings"] if f["code"] == "browser_download_executable")
    assert download["severity"] == "WARN"


def test_non_browser_sqlite_is_ignored(tmp_path):
    db = tmp_path / "other.db"
    con = sqlite3.connect(db)
    try:
        con.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, text TEXT)")
        con.commit()
    finally:
        con.close()
    assert BrowserAnalyzer().applies(_ctx(db)) is False


def test_broken_database_does_not_raise(tmp_path):
    db = tmp_path / "History"
    db.write_bytes(b"not a sqlite database")
    assert BrowserAnalyzer().applies(_ctx(db)) is False
