"""Read-only catalog comparison tests with isolated synthetic CISA-shaped data."""
from copy import deepcopy
import hashlib
import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.parse import urlencode

import server
from kev_core import MAX_SOURCE_BYTES, Monitor, Store, ValidationError, normalize_catalog
from kev_features import CHANGE_FIELDS, SnapshotMismatchError, compare_snapshots, parse_changes_query


def item(number, **updates):
    return {
        "cveID": f"CVE-2026-{number:05d}", "vendorProject": "Synthetic Vendor", "product": f"Product {number}",
        "vulnerabilityName": "Synthetic title", "dateAdded": "2026-11-25", "shortDescription": "Old description",
        "requiredAction": "Apply vendor updates", "dueDate": "2026-12-16", "knownRansomwareCampaignUse": "Unknown",
        "notes": "https://example.invalid/public-note", "cwes": ["CWE-79", "CWE-89"], **updates,
    }


def raw_catalog(items, version="synthetic-v1"):
    return json.dumps({"catalogVersion": version, "dateReleased": "2026-11-25T19:48:12.4344Z", "count": len(items),
                       "vulnerabilities": items}, ensure_ascii=False, separators=(",", ":")).encode()


class FeatureCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="kev-changes-")
        self.store = Store(Path(self.temp.name) / "synthetic.sqlite3")

    def tearDown(self):
        self.temp.cleanup()

    def save(self, items, when="2026-11-28T01:00:00.000Z", version="synthetic-v1"):
        raw = raw_catalog(items, version)
        reading, catalog = normalize_catalog(raw, when)
        return self.store.snapshot(self.store.apply_success("live", reading, raw, catalog))


class DiffTests(FeatureCase):
    def test_equal_total_can_have_added_removed_and_modified(self):
        old = self.save([item(1), item(2), item(3)])
        new = self.save([item(2), item(3, shortDescription="Changed description"), item(4)], "2026-11-28T02:00:00.000Z")
        result = compare_snapshots(old, new)
        self.assertEqual(result["summary"], {"added": 1, "modified": 1, "removed": 1, "unchanged": 1, "total_before": 3, "total_after": 3, "net_change": 0})
        self.assertEqual([row["kind"] for row in result["items"]], ["removed", "modified", "added"])
        change = result["items"][1]
        self.assertEqual(change["changed_fields"], ["shortDescription"])
        self.assertEqual(change["before"]["shortDescription"], "Old description")
        self.assertEqual(change["after"]["shortDescription"], "Changed description")
        self.assertIsNone(result["items"][0]["after"])
        self.assertIsNone(result["items"][2]["before"])

    def test_only_defined_fact_fields_count_and_cwes_are_a_set(self):
        old = self.save([item(1, unrelated={"anything": "ignored"})])
        new = self.save([item(1, cwes=["CWE-89", "CWE-79", "CWE-79"], unrelated="changed")], "2026-11-28T02:00:00.000Z", "metadata-version-only")
        result = compare_snapshots(old, new)
        self.assertEqual(result["summary"], {"added": 0, "modified": 0, "removed": 0, "unchanged": 1, "total_before": 1, "total_after": 1, "net_change": 0})
        self.assertEqual(result["items"], [])
        self.assertEqual(result["total"], 0)
        self.assertEqual(result["pages"], 0)

    def test_all_fact_fields_and_missing_optional_field_are_detected(self):
        old = self.save([item(1)])
        updates = {field: f"Updated {field}" for field in CHANGE_FIELDS if field not in ("dateAdded", "cwes")}
        updates.update(dateAdded="2026-11-26", cwes=["CWE-20"])
        new = self.save([item(1, **updates)], "2026-11-28T02:00:00.000Z")
        changed = compare_snapshots(old, new)["items"][0]
        self.assertEqual(changed["changed_fields"], list(CHANGE_FIELDS))
        self.assertNotIn("forensicTriage", changed["before"])
        self.assertIn("forensicTriage", changed["after"])

    def test_distinct_unchanged_and_empty_snapshots_are_legitimate_but_same_id_is_not(self):
        nonempty = self.save([item(1)])
        same_data = self.save([item(1)], "2026-11-28T02:00:00.000Z")
        result = compare_snapshots(nonempty, same_data)
        self.assertEqual(result["summary"]["unchanged"], 1)
        self.assertEqual(result["items"], [])
        with self.assertRaises(ValidationError):
            compare_snapshots(nonempty, nonempty)
        empty = self.save([], "2026-11-28T03:00:00.000Z")
        another_empty = self.save([], "2026-11-28T04:00:00.000Z")
        self.assertEqual(compare_snapshots(empty, another_empty)["summary"], dict.fromkeys(("added", "modified", "removed", "unchanged", "total_before", "total_after", "net_change"), 0))
        self.assertEqual(compare_snapshots(nonempty, empty)["summary"]["removed"], 1)

    def test_chronology_uses_fetched_time_then_id_not_argument_or_id_order(self):
        newer = self.save([item(1), item(2)], "2026-11-28T02:00:00+00:00")
        older = self.save([item(1)], "2026-11-28T09:00:00+09:00")
        self.assertGreater(older["id"], newer["id"])
        result = compare_snapshots(newer, older)
        self.assertEqual(result["before"]["id"], older["id"])
        self.assertEqual(result["after"]["id"], newer["id"])
        self.assertTrue(result["order_swapped"])
        self.assertFalse(compare_snapshots(older, newer)["order_swapped"])
        self.assertEqual(result["summary"]["added"], 1)
        same_time = self.save([item(1), item(2), item(3)], "2026-11-28T11:00:00+09:00")
        self.assertEqual(compare_snapshots(same_time, newer)["after"]["id"], same_time["id"])

    def test_kind_search_old_and_new_filter_before_pagination(self):
        old = self.save([item(1, product="Historical name"), item(2)])
        new = self.save([item(1, product="Renamed"), item(3), item(4)], "2026-11-28T02:00:00.000Z")
        self.assertEqual(compare_snapshots(old, new, q="HISTORICAL")["total"], 1)
        self.assertEqual(compare_snapshots(old, new, q="renamed")["total"], 1)
        result = compare_snapshots(old, new, kind="added", page=2, limit=1)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["pages"], 2)
        self.assertEqual(result["items"][0]["cveID"], "CVE-2026-00004")
        self.assertEqual(result["summary"]["removed"], 1)
        self.assertEqual(compare_snapshots(old, new, page=99)["items"], [])

    def test_original_snapshots_daily_and_attempts_are_not_modified(self):
        old = self.save([item(1)])
        new = self.save([item(2)], "2026-11-28T02:00:00.000Z")
        originals = deepcopy((old, new))
        state = self.store.state("live")
        result = compare_snapshots(old, new)
        result["items"][0]["before"]["product"] = "response-only mutation"
        result["before"]["reading"]["unit"] = "response-only mutation"
        self.assertEqual((old, new), originals)
        self.assertEqual(self.store.snapshot(old["id"]), originals[0])
        self.assertEqual(self.store.snapshot(new["id"]), originals[1])
        self.assertEqual(self.store.state("live"), state)
        self.assertNotIn("raw", result["before"])

    def test_inconsistent_raw_reading_hash_or_metadata_is_rejected(self):
        original = self.save([item(1)])
        comparison = self.save([item(1)], "2026-11-28T02:00:00.000Z")
        corruptions = [
            lambda row: row["reading"].update(normalized_value=2),
            lambda row: row["reading"].update(source_url="https://example.invalid/other"),
            lambda row: row.update(raw_sha256="0" * 64),
            lambda row: row.update(raw_count=99),
            lambda row: row.update(catalog_version="wrong-version"),
            lambda row: row.update(raw=b"x" * (MAX_SOURCE_BYTES + 1)),
        ]
        for mutate in corruptions:
            with self.subTest(mutate=mutate):
                row = deepcopy(original); mutate(row)
                with self.assertRaises(SnapshotMismatchError):
                    compare_snapshots(row, comparison)

    def test_safe_factual_projection_and_malformed_optional_values(self):
        old = self.save([])
        new = self.save([item(1, notes="<script>not HTML</script>", hiddenSecret="not projected")], "2026-11-28T02:00:00.000Z")
        facts = compare_snapshots(old, new)["items"][0]["after"]
        self.assertEqual(facts["notes"], "<script>not HTML</script>")
        self.assertNotIn("hiddenSecret", facts)
        for field, value in (("notes", {"unsafe": "object"}), ("cwes", "CWE-79"), ("cwes", [1])):
            with self.subTest(field=field, value=value):
                bad = self.save([item(1, **{field: value})])
                with self.assertRaises(SnapshotMismatchError):
                    compare_snapshots(old, bad)

    def test_query_rejects_missing_duplicate_noninteger_and_oversized_values(self):
        good = {"before": ["1"], "after": ["2"]}
        self.assertEqual(parse_changes_query(good)["limit"], 20)
        invalid = [
            {}, {"before": ["1"]}, dict(good, before=["1", "2"]), dict(good, after=["1"]), dict(good, kind=["unchanged"]),
            dict(good, page=["0"]), dict(good, page=["100001"]), dict(good, page=["+1"]),
            dict(good, limit=["101"]), dict(good, before=["-1"]), dict(good, before=["1.0"]),
            dict(good, before=["１"]), dict(good, after=["1" * 17]), dict(good, q=["x" * 201]),
            dict(good, url=["https://example.invalid"]), dict(good, q=["a", "b"]),
        ]
        for query in invalid:
            with self.subTest(query=query), self.assertRaises(ValidationError):
                parse_changes_query(query)


class ChangesHTTPTests(FeatureCase):
    def setUp(self):
        super().setUp()
        self.monitor = Monitor(self.store, cooldown=0, fetcher=lambda: raw_catalog([item(1)]))
        self.http = server.make_server(port=0, monitor=self.monitor, no_auto=True)
        self.thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.http.shutdown(); self.http.server_close(); self.thread.join(2)
        super().tearDown()

    def get(self, path):
        connection = http.client.HTTPConnection("127.0.0.1", self.http.server_port, timeout=3)
        connection.request("GET", path)
        response = connection.getresponse(); status, body = response.status, response.read(); connection.close()
        return status, body

    def test_missing_and_synthetic_snapshots_are_not_exposed(self):
        self.assertEqual(self.get("/api/changes?before=1&after=2")[0], 404)
        old = self.save([item(1)])
        reading, catalog = normalize_catalog(raw_catalog([item(2)]), "2026-11-28T02:00:00.000Z")
        synthetic_id = self.store.apply_success("lab:00000000-0000-4000-8000-000000000001", reading, raw_catalog([item(2)]), catalog)
        self.assertEqual(self.get(f'/api/changes?before={old["id"]}&after={synthetic_id}')[0], 404)
        self.assertEqual(self.get(f"/api/snapshots/{synthetic_id}")[0], 404)

    def test_http_filtered_diff_and_prior_same_day_snapshot_remain_available(self):
        old = self.save([item(1)])
        new = self.save([item(1, notes="new note"), item(2)], "2026-11-28T02:00:00.000Z")
        query = urlencode({"before": new["id"], "after": old["id"], "kind": "modified", "q": "Product 1", "limit": 1})
        status, raw = self.get("/api/changes?" + query)
        self.assertEqual(status, 200)
        result = json.loads(raw)
        self.assertEqual(result["summary"], {"added": 1, "modified": 1, "removed": 0, "unchanged": 0, "total_before": 1, "total_after": 2, "net_change": 1})
        self.assertEqual(result["before"]["id"], old["id"])
        self.assertTrue(result["order_swapped"])
        self.assertEqual(result["compared_fields"], list(CHANGE_FIELDS))
        self.assertEqual(result["limit"], 1)
        self.assertEqual(result["items"][0]["changed_fields"], ["notes"])
        self.assertEqual(self.get(f'/api/snapshots/{old["id"]}/raw')[1], old["raw"])
        self.assertEqual(json.loads(self.get("/api/vulnerabilities")[1])["snapshot_id"], new["id"])
        self.assertEqual(self.get("/api/state")[0], 200)
        self.assertEqual(self.get("/healthz")[1], b"ok\n")
        for path in ("/kev_features.py", "/data/kev.sqlite3", "/api/changes/raw"):
            self.assertEqual(self.get(path)[0], 404)

    def test_invalid_query_is_400_and_mismatch_422_without_internal_details(self):
        old = self.save([item(1)])
        for query in ("", "before=0&after=1", "before=1&after=1", "before=1&after=2&limit=101", "before=1&after=2&kind=secret", "before=1&after=2&before=2"):
            self.assertEqual(self.get("/api/changes?" + query)[0], 400)
        reading = dict(old["reading"], normalized_value=999)
        bad = self.store.apply_success("live", reading, old["raw"])
        status, body = self.get(f'/api/changes?before={old["id"]}&after={bad}')
        self.assertEqual(status, 422)
        self.assertNotIn(str(self.temp.name).encode(), body)
        self.assertNotIn(b"Traceback", body)
        self.assertEqual(self.store.snapshot(old["id"])["raw_sha256"], hashlib.sha256(old["raw"]).hexdigest())


if __name__ == "__main__":
    unittest.main(verbosity=2)
