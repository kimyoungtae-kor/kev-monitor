"""Shared normalization, transport classification and transactional storage.

Live observations and official synthetic fixtures use the same reading/store
functions. Snapshots are application history, never sealed platform receipts.
"""
from __future__ import annotations

from contextlib import contextmanager, closing
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import socket
import sqlite3
import threading
import time
from typing import Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
import uuid

VERSION = "0.1.0"
SOURCE_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
MAX_SOURCE_BYTES = 16 * 1024 * 1024
ERROR_CODES = {"timeout", "auth", "rate_limit", "offline", "schema_error"}
MESSAGES = {
    "none": "정상 조회한 값을 저장했습니다.",
    "timeout": "외부 원천 응답 시간이 초과됐습니다. 마지막 정상값을 유지합니다.",
    "auth": "외부 데이터 원천이 요청을 거절했습니다. 앱 로그인 오류가 아닙니다.",
    "rate_limit": "외부 원천의 호출 제한입니다. 잠시 후 다시 시도하세요.",
    "offline": "외부 원천에 연결하지 못했습니다. 마지막 정상값을 유지합니다.",
    "schema_error": "외부 원천의 응답 형식을 확인하지 못했습니다. 마지막 정상값을 유지합니다.",
}
try:
    from zoneinfo import ZoneInfo
    KST = ZoneInfo("Asia/Seoul")
except (ImportError, KeyError):
    KST = timezone(timedelta(hours=9), name="Asia/Seoul")


class ValidationError(ValueError):
    pass


class FetchError(Exception):
    def __init__(self, code: str, retry_after: int | None = None):
        self.code = code if code in ERROR_CODES else "offline"
        self.retry_after = retry_after
        super().__init__(MESSAGES[self.code])


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_time(value: str) -> datetime:
    if not isinstance(value, str) or len(value) > 80 or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})", value
    ):
        raise ValidationError("시각은 시간대가 포함된 ISO 형식이어야 합니다.")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError("유효하지 않은 시각입니다.") from exc
    if result.utcoffset() is None:
        raise ValidationError("시각의 시간대가 필요합니다.")
    return result


def kst_date(value: str) -> str:
    return parse_time(value).astimezone(KST).date().isoformat()


READING_KEYS = {"signal_id", "normalized_value", "unit", "source_name", "source_url", "source_time", "fetched_at", "record_timezone", "record_date"}


def validate_reading(value: dict) -> dict:
    if not isinstance(value, dict) or set(value) != READING_KEYS:
        raise ValidationError("정규화 항목이 계약과 다릅니다.")
    if not isinstance(value["signal_id"], str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,99}", value["signal_id"]):
        raise ValidationError("지표 식별자가 올바르지 않습니다.")
    n = value["normalized_value"]
    if isinstance(n, bool) or not isinstance(n, (int, float)) or not math.isfinite(n):
        raise ValidationError("정규화 값은 유한한 숫자여야 합니다.")
    for key, limit in (("unit", 24), ("source_name", 120)):
        if not isinstance(value[key], str) or not value[key].strip() or len(value[key]) > limit:
            raise ValidationError("단위 또는 출처 이름이 올바르지 않습니다.")
    if not isinstance(value["source_url"], str) or len(value["source_url"]) > 2048:
        raise ValidationError("출처 URL이 올바르지 않습니다.")
    try:
        url = urlsplit(value["source_url"])
        if url.scheme != "https" or not url.hostname or url.username or url.password:
            raise ValueError
    except ValueError as exc:
        raise ValidationError("공개 HTTPS 출처 URL이 필요합니다.") from exc
    if value["source_time"] is not None:
        parse_time(value["source_time"])
    if value["record_timezone"] != "Asia/Seoul" or value["record_date"] != kst_date(value["fetched_at"]):
        raise ValidationError("일별 날짜는 조회 시각의 Asia/Seoul 날짜여야 합니다.")
    return dict(value)


def load_json(raw: bytes):
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (UnicodeError, ValueError, TypeError) as exc:
        raise ValidationError("JSON 응답을 해석하지 못했습니다.") from exc


def normalize_catalog(raw: bytes, fetched_at: str) -> tuple[dict, dict]:
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_SOURCE_BYTES:
        raise ValidationError("원천 응답 크기가 올바르지 않습니다.")
    catalog = load_json(raw)
    if not isinstance(catalog, dict):
        raise ValidationError("원천 응답은 객체여야 합니다.")
    count, items = catalog.get("count"), catalog.get("vulnerabilities")
    if isinstance(count, bool) or not isinstance(count, int) or count < 0 or not isinstance(items, list) or count != len(items):
        raise ValidationError("원천 count와 취약점 개수가 다릅니다.")
    version = catalog.get("catalogVersion")
    if not isinstance(version, str) or not version.strip() or len(version) > 100:
        raise ValidationError("원천 버전을 확인하지 못했습니다.")
    parse_time(catalog.get("dateReleased"))
    seen = set()
    for item in items:
        if not isinstance(item, dict):
            raise ValidationError("취약점 항목이 올바르지 않습니다.")
        cve = item.get("cveID")
        if not isinstance(cve, str) or not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve) or cve in seen:
            raise ValidationError("CVE 식별자가 올바르지 않습니다.")
        seen.add(cve)
        for key in ("vendorProject", "product", "vulnerabilityName"):
            if not isinstance(item.get(key), str) or not item[key].strip():
                raise ValidationError("취약점 필수 문자열을 확인하지 못했습니다.")
        try:
            added = item["dateAdded"]
            if not isinstance(added, str) or date.fromisoformat(added).isoformat() != added:
                raise ValueError
        except (KeyError, ValueError, TypeError) as exc:
            raise ValidationError("취약점 추가일이 올바르지 않습니다.") from exc
    reading = validate_reading({
        "signal_id": "cisa-kev-count", "normalized_value": count, "unit": "건",
        "source_name": "CISA KEV Catalog · 공식 GitHub 미러", "source_url": SOURCE_URL,
        "source_time": catalog["dateReleased"], "fetched_at": fetched_at,
        "record_timezone": "Asia/Seoul", "record_date": kst_date(fetched_at),
    })
    return reading, catalog


def classify_transport(error: Exception) -> FetchError:
    if isinstance(error, FetchError):
        return error
    if isinstance(error, HTTPError):
        retry = error.headers.get("Retry-After") if error.headers else None
        retry = min(int(retry), 86400) if retry and retry.isdigit() else None
        if error.code in (401, 403):
            return FetchError("auth")
        if error.code == 429:
            return FetchError("rate_limit", retry)
        return FetchError("schema_error")
    reason = error.reason if isinstance(error, URLError) else error
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return FetchError("timeout")
    if isinstance(error, (ValidationError, UnicodeError, json.JSONDecodeError)):
        return FetchError("schema_error")
    return FetchError("offline")


def fetch_catalog(opener: Callable | None = None, timeout: float = 12) -> bytes:
    request = Request(SOURCE_URL, headers={"Accept": "application/json", "User-Agent": "KEV-Monitor/0.1 (public catalog monitor)"})
    try:
        with (opener or urlopen)(request, timeout=timeout) as response:
            status = getattr(response, "status", 200)
            if not 200 <= status < 300:
                raise HTTPError(SOURCE_URL, status, "Upstream rejected request", getattr(response, "headers", {}), None)
            if getattr(response, "url", SOURCE_URL) != SOURCE_URL:
                raise FetchError("offline")
            raw = response.read(MAX_SOURCE_BYTES + 1)
            if len(raw) > MAX_SOURCE_BYTES:
                raise FetchError("schema_error")
            return raw
    except Exception as exc:
        raise classify_transport(exc) from None


def synthetic_scope(session: str) -> str:
    try:
        identifier = uuid.UUID(session)
        if str(identifier) != session.lower():
            raise ValueError
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValidationError("합성 세션은 UUID 형식이어야 합니다.") from exc
    return "lab:" + str(identifier)


class FixtureLibrary:
    def __init__(self, base: Path | None = None):
        self.base = base or Path(__file__).parent / "fixtures" / "official"
        manifest = load_json((self.base / "asset-manifest.json").read_bytes())
        for asset in manifest["files"]:
            target = self.base / asset["path"]
            if not target.resolve().is_relative_to(self.base.resolve()):
                raise ValidationError("공개 자료 경로가 올바르지 않습니다.")
            raw = target.read_bytes()
            if len(raw) != asset["bytes"] or hashlib.sha256(raw).hexdigest() != asset["sha256"]:
                raise ValidationError("공개 자료 무결성이 일치하지 않습니다.")
        index = load_json((self.base / "fixture-manifest.json").read_bytes())
        self.fixtures = {}
        for item in index["fixtures"]:
            raw = (self.base / "fixtures" / item["file"]).read_bytes()
            fixture = load_json(raw)
            canonical = json.dumps(fixture, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
            if "sha256-" + hashlib.sha256(canonical).hexdigest() != item["canonical_sha256"]:
                raise ValidationError("합성 자료 canonical 지문이 일치하지 않습니다.")
            if fixture["fixture_id"] != item["fixture_id"] or fixture["contract_version"] != "1.1.0":
                raise ValidationError("합성 자료 계약이 다릅니다.")
            self.fixtures[item["fixture_id"]] = (fixture, raw)
        if len(self.fixtures) != 9:
            raise ValidationError("공식 합성 자료9개가 필요합니다.")

    def list(self) -> list[dict]:
        return [{"fixture_id": key, "description_ko": value[0]["description_ko"]} for key, value in self.fixtures.items()]

    def get(self, fixture_id: str) -> tuple[dict, bytes]:
        if fixture_id not in self.fixtures:
            raise ValidationError("지원하지 않는 합성 자료입니다.")
        return self.fixtures[fixture_id]


class Store:
    def __init__(self, database: str | Path):
        self.database = str(database)
        Path(database).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.database, timeout=15)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL,
                    reading TEXT NOT NULL, raw BLOB NOT NULL, raw_sha256 TEXT NOT NULL,
                    delta REAL, previous_date TEXT, previous_snapshot_id INTEGER,
                    catalog_version TEXT, raw_count INTEGER, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS daily (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL,
                    signal_id TEXT NOT NULL, record_date TEXT NOT NULL,
                    snapshot_id INTEGER NOT NULL REFERENCES snapshots(id),
                    first_fetched_at TEXT NOT NULL, last_fetched_at TEXT NOT NULL,
                    UNIQUE(scope,signal_id,record_date)
                );
                CREATE TABLE IF NOT EXISTS attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL,
                    fetched_at TEXT NOT NULL, success INTEGER NOT NULL,
                    error_code TEXT NOT NULL, snapshot_id INTEGER REFERENCES snapshots(id),
                    retry_after_seconds INTEGER
                );
                CREATE TABLE IF NOT EXISTS scope_status (
                    scope TEXT PRIMARY KEY, current_snapshot_id INTEGER REFERENCES snapshots(id),
                    freshness TEXT NOT NULL, error_code TEXT NOT NULL,
                    last_attempt_at TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS snapshots_no_update BEFORE UPDATE ON snapshots
                BEGIN SELECT RAISE(ABORT,'immutable snapshot'); END;
                CREATE TRIGGER IF NOT EXISTS snapshots_no_delete BEFORE DELETE ON snapshots
                BEGIN SELECT RAISE(ABORT,'immutable snapshot'); END;
            """)

    @contextmanager
    def connection(self, write: bool = False):
        db = sqlite3.connect(self.database, timeout=15, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def apply_success(self, scope: str, value: dict, raw: bytes, catalog: dict | None = None) -> int:
        reading = validate_reading(value)
        with self.connection(write=True) as db:
            previous = db.execute("""SELECT d.record_date,d.snapshot_id,s.reading FROM daily d JOIN snapshots s ON d.snapshot_id=s.id
                WHERE d.scope=? AND d.signal_id=? AND d.record_date<? ORDER BY d.record_date DESC LIMIT 1""",
                (scope, reading["signal_id"], reading["record_date"])).fetchone()
            delta = None
            if previous:
                earlier = json.loads(previous["reading"])
                if earlier["unit"] == reading["unit"]:
                    delta = reading["normalized_value"] - earlier["normalized_value"]
            cursor = db.execute("""INSERT INTO snapshots(scope,reading,raw,raw_sha256,delta,previous_date,previous_snapshot_id,catalog_version,raw_count,created_at)
                VALUES(?,?,?,?,?,?,?,?,?,?)""", (scope, json.dumps(reading, ensure_ascii=False, separators=(",", ":")),
                raw, hashlib.sha256(raw).hexdigest(), delta, previous["record_date"] if previous else None,
                previous["snapshot_id"] if previous else None, catalog["catalogVersion"] if catalog else None,
                catalog["count"] if catalog else None, utc_now()))
            snapshot_id = cursor.lastrowid
            db.execute("""INSERT INTO daily(scope,signal_id,record_date,snapshot_id,first_fetched_at,last_fetched_at)
                VALUES(?,?,?,?,?,?) ON CONFLICT(scope,signal_id,record_date) DO UPDATE SET
                snapshot_id=excluded.snapshot_id,last_fetched_at=excluded.last_fetched_at""",
                (scope, reading["signal_id"], reading["record_date"], snapshot_id, reading["fetched_at"], reading["fetched_at"]))
            db.execute("INSERT INTO attempts(scope,fetched_at,success,error_code,snapshot_id) VALUES(?,?,1,'none',?)", (scope, reading["fetched_at"], snapshot_id))
            db.execute("""INSERT INTO scope_status(scope,current_snapshot_id,freshness,error_code,last_attempt_at)
                VALUES(?,?,'fresh','none',?) ON CONFLICT(scope) DO UPDATE SET current_snapshot_id=excluded.current_snapshot_id,
                freshness='fresh',error_code='none',last_attempt_at=excluded.last_attempt_at""", (scope, snapshot_id, reading["fetched_at"]))
            return snapshot_id

    def apply_error(self, scope: str, code: str, fetched_at: str, retry_after: int | None = None):
        if code not in ERROR_CODES:
            raise ValidationError("지원하지 않는 오류 분류입니다.")
        parse_time(fetched_at)
        with self.connection(write=True) as db:
            db.execute("INSERT INTO attempts(scope,fetched_at,success,error_code,retry_after_seconds) VALUES(?,?,0,?,?)", (scope, fetched_at, code, retry_after))
            db.execute("""INSERT INTO scope_status(scope,current_snapshot_id,freshness,error_code,last_attempt_at)
                VALUES(?,NULL,'stale',?,?) ON CONFLICT(scope) DO UPDATE SET freshness='stale',
                error_code=excluded.error_code,last_attempt_at=excluded.last_attempt_at""", (scope, code, fetched_at))

    def reset(self, scope: str):
        if not scope.startswith("lab:"):
            raise ValidationError("실제 기록은 초기화할 수 없습니다.")
        synthetic_scope(scope[4:])
        with self.connection(write=True) as db:
            for table in ("daily", "attempts", "scope_status"):
                db.execute(f"DELETE FROM {table} WHERE scope=?", (scope,))

    def state(self, scope: str, schedule: dict | None = None) -> dict:
        with self.connection() as db:
            status = db.execute("SELECT * FROM scope_status WHERE scope=?", (scope,)).fetchone()
            snapshot = db.execute("SELECT * FROM snapshots WHERE id=?", (status["current_snapshot_id"],)).fetchone() if status and status["current_snapshot_id"] else None
            rows = db.execute("""SELECT d.id,d.snapshot_id,s.reading,s.delta FROM daily d JOIN snapshots s ON d.snapshot_id=s.id
                WHERE d.scope=? ORDER BY d.record_date,d.id""", (scope,)).fetchall()
            attempts = db.execute("SELECT id,fetched_at,success,error_code,snapshot_id FROM attempts WHERE scope=? ORDER BY id DESC LIMIT 50", (scope,)).fetchall()
            return {
                "version": VERSION, "mode": "live" if scope == "live" else "synthetic",
                "reading": json.loads(snapshot["reading"]) if snapshot else None,
                "status": {"freshness": status["freshness"] if status else "empty", "error_code": status["error_code"] if status else "none",
                    "message": MESSAGES[status["error_code"]] if status else "아직 수집한 정상값이 없습니다.", "last_attempt_at": status["last_attempt_at"] if status else None},
                "daily": [dict(json.loads(row["reading"]), id=row["id"], snapshot_id=row["snapshot_id"], delta=row["delta"]) for row in rows],
                "delta": snapshot["delta"] if snapshot else None, "previous_date": snapshot["previous_date"] if snapshot else None,
                "attempts": [dict(row, success=bool(row["success"])) for row in attempts],
                "catalog": {"version": snapshot["catalog_version"], "count": snapshot["raw_count"], "dateReleased": json.loads(snapshot["reading"])["source_time"]} if snapshot and scope == "live" else None,
                "schedule": schedule or {"enabled": False, "interval_seconds": 3600, "next_run_at": None},
            }

    def snapshot(self, snapshot_id: int, scope: str = "live") -> dict | None:
        with self.connection() as db:
            row = db.execute("SELECT * FROM snapshots WHERE id=? AND scope=?", (snapshot_id, scope)).fetchone()
            if not row:
                return None
            return {"id": row["id"], "reading": json.loads(row["reading"]), "delta": row["delta"], "previous_date": row["previous_date"],
                "catalog_version": row["catalog_version"], "raw_sha256": row["raw_sha256"], "raw_count": row["raw_count"], "raw": bytes(row["raw"])}


class Monitor:
    def __init__(self, store: Store, fixtures: FixtureLibrary | None = None, *, fetcher: Callable = fetch_catalog, clock: Callable = utc_now, interval: int = 3600, enabled: bool = False, cooldown: float = 5):
        self.store, self.fixtures, self.fetcher, self.clock = store, fixtures or FixtureLibrary(), fetcher, clock
        self.interval, self.enabled, self.cooldown = interval, enabled, cooldown
        self.next_run_at = None
        self._lock = threading.Lock()
        self._last_collect = float("-inf")
        self._stop = threading.Event()
        self._thread = None

    def schedule(self):
        return {"enabled": self.enabled, "interval_seconds": self.interval, "next_run_at": self.next_run_at}

    def state(self):
        return self.store.state("live", self.schedule())

    def collect(self):
        with self._lock:
            if time.monotonic() - self._last_collect < self.cooldown:
                return self.state()
            fetched_at = self.clock()
            try:
                raw = self.fetcher()
                fetched_at = self.clock()
                reading, catalog = normalize_catalog(raw, fetched_at)
            except Exception as exc:
                error = classify_transport(exc)
                self.store.apply_error("live", error.code, fetched_at, error.retry_after)
            else:
                self.store.apply_success("live", reading, raw, catalog)
            self._last_collect = time.monotonic()
            return self.state()

    def replay(self, session: str, fixture_id: str):
        scope = synthetic_scope(session)
        fixture, raw = self.fixtures.get(fixture_id)
        transport = fixture["transport"]
        meta_time = fixture["virtual_now"]
        try:
            if transport["mode"] == "timeout":
                raise FetchError("timeout")
            if transport["mode"] == "offline":
                raise FetchError("offline")
            status = transport["status"]
            if status in (401, 403):
                raise FetchError("auth")
            if status == 429:
                raise FetchError("rate_limit", int(transport["headers"].get("retry-after", "0")) or None)
            if not isinstance(status, int) or not 200 <= status < 300:
                raise FetchError("schema_error")
            reading = validate_reading(fixture["payload"])
        except Exception as exc:
            error = classify_transport(exc)
            self.store.apply_error(scope, error.code, meta_time, error.retry_after)
        else:
            self.store.apply_success(scope, reading, raw)
        return self.store.state(scope)

    def start(self):
        if not self.enabled or self._thread:
            return
        def run():
            while not self._stop.is_set():
                try:
                    self.collect()
                except Exception:
                    pass  # No stack traces, local paths or upstream exception strings in public logs.
                self.next_run_at = (datetime.now(timezone.utc) + timedelta(seconds=self.interval)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
                if self._stop.wait(self.interval):
                    break
        self._thread = threading.Thread(target=run, name="kev-collector", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
