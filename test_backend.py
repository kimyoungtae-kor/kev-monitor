"""Isolated backend tests. Synthetic fixtures/fake transport are not live evidence."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import hashlib
import http.client
import io
import json
from email.message import Message
from pathlib import Path
import socket
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
import uuid

import server
from kev_core import (FixtureLibrary, FetchError, Monitor, SOURCE_URL, Store,
                      ValidationError, classify_transport, fetch_catalog,
                      kst_date, normalize_catalog, synthetic_scope, validate_reading)


def catalog_bytes():
    return json.dumps({"catalogVersion": "synthetic-test-version", "dateReleased": "2026-11-25T19:48:12.4344Z", "count": 2,
        "vulnerabilities": [
            {"cveID": "CVE-2026-10001", "vendorProject": "Synthetic Alpha", "product": "Example A", "vulnerabilityName": "Synthetic example", "dateAdded": "2026-11-25", "knownRansomwareCampaignUse": "Known"},
            {"cveID": "CVE-2026-10002", "vendorProject": "Synthetic Beta", "product": "Example B", "vulnerabilityName": "<img src=x onerror=alert(1)>", "dateAdded": "2026-11-24", "knownRansomwareCampaignUse": "Unknown"},
        ]}, ensure_ascii=False).encode()


class TemporaryStore(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="kev-backend-test-")
        self.store = Store(Path(self.temp.name) / "test.sqlite3")
        self.library = FixtureLibrary()
        self.monitor = Monitor(self.store, self.library, cooldown=0, fetcher=catalog_bytes,
                               clock=lambda: "2026-11-28T02:00:00.000Z")
        self.session = str(uuid.uuid4())
        self.scope = synthetic_scope(self.session)

    def tearDown(self):
        self.temp.cleanup()

    def replay(self, identifier):
        return self.monitor.replay(self.session, identifier)

    def baseline(self):
        first = self.replay("T04-NORMAL-D1-A")
        second = self.replay("T04-NORMAL-D1-B")
        self.assertEqual(first["daily"][0]["id"], second["daily"][0]["id"])
        return second


class CoreTests(TemporaryStore):
    def test_official_nine_fixtures_raw_and_canonical_integrity(self):
        self.assertEqual(len(self.library.fixtures), 9)
        self.assertEqual(len(self.library.list()), 9)

    def test_same_kst_day_preserves_id_and_updates_to_105(self):
        state = self.baseline()
        self.assertEqual(len(state["daily"]), 1)
        self.assertEqual(state["reading"]["normalized_value"], 105)
        self.assertIsNone(state["reading"]["source_time"])
        self.assertIsNone(state["delta"])
        self.assertEqual(len(state["attempts"]), 2)

    def test_each_failure_is_independent_and_preserves_last_good(self):
        failures = {"T04-TIMEOUT": "timeout", "T04-AUTH-401": "auth", "T04-RATE-429": "rate_limit", "T04-OFFLINE": "offline", "T04-SCHEMA-BREAK": "schema_error"}
        for fixture_id, code in failures.items():
            with self.subTest(fixture=fixture_id):
                self.store.reset(self.scope)
                baseline = self.baseline()
                state = self.replay(fixture_id)
                self.assertEqual(state["reading"], baseline["reading"])
                self.assertEqual(state["daily"], baseline["daily"])
                self.assertEqual(state["status"]["freshness"], "stale")
                self.assertEqual(state["status"]["error_code"], code)
                self.assertEqual(len(state["attempts"]), 3)

    def test_explicit_recovery_adds_one_day_then_upserts(self):
        self.baseline(); self.replay("T04-TIMEOUT")
        state = self.replay("T04-RECOVER-D2")
        self.assertEqual((state["status"]["freshness"], state["status"]["error_code"]), ("fresh", "none"))
        self.assertEqual(state["reading"]["normalized_value"], 120)
        self.assertEqual(state["delta"], 15)
        self.assertEqual(state["previous_date"], "2026-08-24")
        self.assertEqual(len(state["daily"]), 2)
        self.assertEqual(state["daily"][1]["record_date"], "2026-08-25")
        row_id = state["daily"][1]["id"]
        self.assertEqual(self.replay("T04-RECOVER-D2")["daily"][1]["id"], row_id)

    def test_utc_to_kst_boundary_and_required_offset(self):
        self.assertEqual(kst_date("2026-08-24T14:59:59Z"), "2026-08-24")
        self.assertEqual(kst_date("2026-08-24T15:00:00Z"), "2026-08-25")
        self.assertEqual(kst_date("2026-08-25T00:00:00+09:00"), "2026-08-25")
        with self.assertRaises(ValidationError):
            kst_date("2026-08-24T15:00:00")

    def test_strict_normalized_types_keys_and_real_calendar_dates(self):
        reading = self.library.get("T04-NORMAL-D1-A")[0]["payload"]
        variants = [dict(reading, normalized_value=True), dict(reading, normalized_value="100"), dict(reading, normalized_value=float("nan")), dict(reading, record_date="2026-02-30"), dict(reading, source_url="http://example.invalid/"), dict(reading, secret="not allowed")]
        for invalid in variants:
            with self.subTest(keys=list(invalid)):
                with self.assertRaises(ValidationError):
                    validate_reading(invalid)

    def test_catalog_count_rows_ids_and_dates_are_validated(self):
        raw = catalog_bytes()
        reading, catalog = normalize_catalog(raw, "2026-11-28T02:00:00Z")
        self.assertEqual(reading["normalized_value"], 2)
        self.assertEqual(reading["source_time"], "2026-11-25T19:48:12.4344Z")
        for change in (lambda c: c.update(count=3), lambda c: c.update(count=True), lambda c: c["vulnerabilities"][0].update(dateAdded="2026-02-30"), lambda c: c["vulnerabilities"][1].update(cveID=c["vulnerabilities"][0]["cveID"])):
            bad = deepcopy(catalog); change(bad)
            with self.assertRaises(ValidationError):
                normalize_catalog(json.dumps(bad).encode(), "2026-11-28T02:00:00Z")

    def test_immutable_snapshot_preserves_raw_and_original_delta(self):
        d1 = self.library.get("T04-NORMAL-D1-B")[0]["payload"]
        d2 = self.library.get("T04-NORMAL-D2")[0]["payload"]
        raw = b'{ "original": "unchanged bytes" }\n'
        first = self.store.apply_success("live", d1, raw)
        second = self.store.apply_success("live", d2, b"second")
        before = self.store.snapshot(second)
        self.store.apply_success("live", dict(d1, normalized_value=110), b"later-day-one")
        self.assertEqual(self.store.snapshot(second), before)
        self.assertEqual(before["delta"], 15)
        self.assertEqual(self.store.snapshot(first)["raw"], raw)
        self.assertEqual(self.store.snapshot(first)["raw_sha256"], hashlib.sha256(raw).hexdigest())
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(write=True) as db:
                db.execute("UPDATE snapshots SET delta=0 WHERE id=?", (second,))
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(write=True) as db:
                db.execute("DELETE FROM snapshots WHERE id=?", (second,))

    def test_reset_cannot_touch_live_other_session_or_snapshots(self):
        self.monitor.collect(); self.baseline()
        other = str(uuid.uuid4()); self.monitor.replay(other, "T04-NORMAL-D1-A")
        live = self.monitor.state()
        with self.store.connection() as db:
            count = db.execute("SELECT count(*) FROM snapshots").fetchone()[0]
        self.store.reset(self.scope)
        self.assertEqual(self.store.state(self.scope)["daily"], [])
        self.assertEqual(self.monitor.state(), live)
        self.assertEqual(len(self.store.state(synthetic_scope(other))["daily"]), 1)
        with self.store.connection() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM snapshots").fetchone()[0], count)
        with self.assertRaises(ValidationError):
            self.store.reset("live")

    def test_concurrent_upserts_keep_one_stable_daily_id(self):
        baseline = self.baseline()
        reading = baseline["reading"]
        def write(index):
            self.store.apply_success(self.scope, dict(reading, normalized_value=200 + index), str(index).encode())
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(write, range(16)))
        state = self.store.state(self.scope)
        self.assertEqual(len(state["daily"]), 1)
        self.assertEqual(state["daily"][0]["id"], baseline["daily"][0]["id"])
        self.assertEqual(len(state["attempts"]), 18)
        with self.store.connection() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM snapshots WHERE scope=?", (self.scope,)).fetchone()[0], 18)

    def test_live_fetch_failure_preserves_previous_catalog(self):
        self.monitor.collect(); baseline = self.monitor.state()
        self.monitor.fetcher = lambda: (_ for _ in ()).throw(URLError(socket.timeout()))
        failed = self.monitor.collect()
        self.assertEqual(failed["reading"], baseline["reading"])
        self.assertEqual(failed["daily"], baseline["daily"])
        self.assertEqual(failed["catalog"], baseline["catalog"])
        self.assertEqual(failed["status"]["error_code"], "timeout")

    def test_expected_fixture_values_do_not_drive_product_state(self):
        fixture, raw = self.library.get("T04-NORMAL-D1-A")
        altered = deepcopy(fixture); altered["expected"]["stored_value"] = 999999
        self.library.fixtures["T04-NORMAL-D1-A"] = (altered, raw)
        self.assertEqual(self.replay("T04-NORMAL-D1-A")["reading"]["normalized_value"], 100)

    def test_rate_limit_retry_after_is_observed_not_guessed(self):
        self.baseline(); self.replay("T04-RATE-429")
        with self.store.connection() as db:
            row = db.execute("SELECT retry_after_seconds FROM attempts WHERE scope=? ORDER BY id DESC LIMIT 1", (self.scope,)).fetchone()
        self.assertEqual(row[0], 60)

    def test_network_error_classification_uses_safe_enum(self):
        for error, code in [(TimeoutError(), "timeout"), (URLError(socket.timeout()), "timeout"), (URLError(socket.gaierror()), "offline"), (HTTPError(SOURCE_URL, 401, "x", {}, None), "auth"), (HTTPError(SOURCE_URL, 403, "x", {}, None), "auth"), (HTTPError(SOURCE_URL, 429, "x", {"Retry-After": "60"}, None), "rate_limit"), (HTTPError(SOURCE_URL, 503, "x", {}, None), "schema_error"), (ValidationError("x"), "schema_error")]:
            with self.subTest(code=code):
                self.assertEqual(classify_transport(error).code, code)

    def test_collect_coalesces_concurrent_requests(self):
        calls = []; gate = threading.Event()
        def fetch():
            calls.append(True); gate.wait(2); return catalog_bytes()
        monitor = Monitor(self.store, self.library, fetcher=fetch, cooldown=5)
        with ThreadPoolExecutor(max_workers=5) as pool:
            jobs = [pool.submit(monitor.collect) for _ in range(5)]
            gate.set(); results = [job.result() for job in jobs]
        self.assertEqual(len(calls), 1)
        self.assertTrue(all(len(state["attempts"]) == 1 for state in results))


class HTTPTests(TemporaryStore):
    def setUp(self):
        super().setUp()
        root = Path(self.temp.name) / "static"; (root / "web").mkdir(parents=True)
        (root / "web" / "index.html").write_text("<main>synthetic HTTP test</main>", encoding="utf-8")
        self.root_patch = patch.object(server, "ROOT", root); self.root_patch.start()
        self.http = server.make_server(port=0, monitor=self.monitor, no_auto=True)
        self.thread = threading.Thread(target=self.http.serve_forever, daemon=True); self.thread.start()

    def tearDown(self):
        self.http.shutdown(); self.http.server_close(); self.thread.join(2)
        self.root_patch.stop(); super().tearDown()

    def request(self, path, value=None, *, origin=None, raw=None):
        client = http.client.HTTPConnection("127.0.0.1", self.http.server_port, timeout=5)
        method, body, headers = "GET", None, {}
        if value is not None or raw is not None:
            method = "POST"; body = raw if raw is not None else json.dumps(value).encode(); headers["Content-Type"] = "application/json"
        if origin:
            headers["Origin"] = origin
        client.request(method, path, body, headers)
        response = client.getresponse(); data = response.read(); status, result_headers = response.status, dict(response.getheaders()); client.close()
        return status, data, result_headers

    def test_static_allowlist_and_health_cannot_expose_source_or_database(self):
        self.assertEqual(self.request("/")[0], 200)
        self.assertEqual(self.request("/healthz")[1], b"ok\n")
        for path in ("/server.py", "/kev_core.py", "/data/kev.sqlite3", "/../server.py", "/%2e%2e/server.py", "/API.md"):
            self.assertEqual(self.request(path)[0], 404)

    def test_origin_size_and_extra_live_payload_are_rejected(self):
        status, body, _ = self.request("/api/collect", {}, origin="https://attacker.invalid")
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["error"]["code"], "invalid_request")
        status, body, _ = self.request("/api/collect", raw=b"x" * 4097)
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)["error"]["code"], "invalid_request")
        self.assertEqual(self.request("/api/collect", {"url": "https://attacker.invalid", "fetched_at": "2026-08-25T00:00:00Z"})[0], 400)
        self.assertEqual(self.monitor.state()["attempts"], [])
        status, body, _ = self.request("/api/collect", {}, origin=f"http://127.0.0.1:{self.http.server_port}")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["reading"]["normalized_value"], 2)

    def test_slow_rejected_body_does_not_block_error_or_write_database(self):
        client = http.client.HTTPConnection("127.0.0.1", self.http.server_port, timeout=3)
        client.putrequest("POST", "/api/collect")
        client.putheader("Origin", "https://attacker.invalid")
        client.putheader("Content-Type", "application/json")
        client.putheader("Content-Length", "2")
        client.endheaders()  # Deliberately no body: the bounded drain must time out.
        response = client.getresponse()
        self.assertEqual(response.status, 403)
        self.assertEqual(json.loads(response.read())["error"]["code"], "invalid_request")
        client.close()
        self.assertEqual(self.monitor.state()["attempts"], [])

    def test_lab_uuid_and_scope_isolation(self):
        self.assertEqual(self.request("/api/lab/replay?session=live", {"fixture_id": "T04-NORMAL-D1-A"})[0], 400)
        endpoint = "/api/lab/replay?session=" + self.session
        status, raw, _ = self.request(endpoint, {"fixture_id": "T04-NORMAL-D1-A"})
        self.assertEqual(status, 200)
        state = json.loads(raw); self.assertEqual(state["mode"], "synthetic")
        self.assertEqual(self.monitor.state()["daily"], [])
        synthetic_snapshot = state["daily"][0]["snapshot_id"]
        self.assertEqual(self.request(f"/api/snapshots/{synthetic_snapshot}")[0], 404)
        self.assertEqual(self.request("/api/lab/retry?session=" + self.session, {})[0], 200)

    def test_live_raw_snapshot_bytes_and_metadata_match(self):
        status, body, _ = self.request("/api/collect", {})
        self.assertEqual(status, 200)
        state = json.loads(body); snapshot_id = state["daily"][0]["snapshot_id"]
        status, raw, headers = self.request(f"/api/snapshots/{snapshot_id}/raw")
        self.assertEqual(raw, catalog_bytes())
        self.assertIn("attachment", headers["Content-Disposition"])
        info = json.loads(self.request(f"/api/snapshots/{snapshot_id}")[1])
        self.assertEqual(info["raw_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(info["reading"], state["reading"])
        self.assertNotIn("raw", info)

    def test_vulnerability_filters_apply_before_pagination(self):
        self.monitor.collect()
        listing = json.loads(self.request("/api/vulnerabilities?q=example&limit=1&page=2")[1])
        self.assertEqual(listing["total"], 2); self.assertEqual(len(listing["items"]), 1)
        filtered = json.loads(self.request("/api/vulnerabilities?ransomware=Unknown&limit=1")[1])
        self.assertEqual(filtered["total"], 1)
        self.assertEqual(filtered["items"][0]["cveID"], "CVE-2026-10002")
        self.assertEqual(self.request("/api/vulnerabilities?limit=101")[0], 400)


class RejectedBodyTests(unittest.TestCase):
    def test_drain_bounds_consumption_and_restores_timeout_even_on_read_failure(self):
        class Connection:
            timeout = 7
            def gettimeout(self):
                return self.timeout
            def settimeout(self, value):
                self.timeout = value
        class Reader(io.BytesIO):
            requested = None
            fail = False
            def read(self, size):
                self.requested = size
                if self.fail:
                    raise TimeoutError("synthetic slow body")
                return super().read(size)
        cases = [
            ("2", False, None, False, 2), ("4097", False, None, False, 4097),
            ("2", False, None, True, 2), ("4098", False, None, False, None),
            ("2", True, None, False, None), ("2", False, "chunked", False, None),
            ("2", False, "", False, None), ("-1", False, None, False, None),
            ("２", False, None, False, None), (None, False, None, False, None),
            ("1" * 5000, False, None, False, None),
        ]
        for length, consumed, transfer, fail, expected in cases:
            with self.subTest(length=length, consumed=consumed, transfer=transfer, fail=fail):
                handler = object.__new__(server.Handler)
                handler.headers = Message()
                if length is not None:
                    handler.headers["Content-Length"] = length
                if transfer is not None:
                    handler.headers["Transfer-Encoding"] = transfer
                handler.connection = Connection()
                handler.rfile = Reader(b"x" * 4097)
                handler.rfile.fail = fail
                handler._body_read = consumed
                handler.drain_rejected_body()
                self.assertEqual(handler.rfile.requested, expected)
                self.assertEqual(handler.connection.timeout, 7)
        handler.headers = Message()
        handler.headers["Content-Length"] = "2"
        handler.headers["Content-Length"] = "2"
        handler.rfile = Reader(b"{}")
        handler._body_read = False
        handler.drain_rejected_body()
        self.assertIsNone(handler.rfile.requested)


if __name__ == "__main__":
    unittest.main(verbosity=2)
