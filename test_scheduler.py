"""Short-interval scheduler checks with fake upstream data and temporary DBs."""
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import threading
import time
import unittest

from kev_core import Monitor, Store, parse_time

SYNTHETIC_RAW = b'{"catalogVersion":"synthetic-scheduler-test","dateReleased":"2026-08-24T00:00:00Z","count":0,"vulnerabilities":[]}'


class Probe:
    def __init__(self):
        self.lock = threading.Lock()
        self.calls = []

    def __call__(self):
        with self.lock:
            self.calls.append(time.monotonic())
        return SYNTHETIC_RAW

    def count(self):
        with self.lock:
            return len(self.calls)


class SchedulerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="kev-scheduler-test-")
        self.store = Store(Path(self.temp.name) / "scheduler.sqlite3")
        self.probe = Probe()
        self.monitor = None

    def tearDown(self):
        if self.monitor:
            self.monitor.stop()
            if self.monitor._thread:
                self.monitor._thread.join(2)
                self.assertFalse(self.monitor._thread.is_alive(), "Owned scheduler did not finish")
        self.temp.cleanup()

    def wait_until(self, predicate, timeout=2):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.005)
        self.fail("Owned short-interval scheduler did not reach the expected state")

    def test_start_collects_once_and_sets_real_clock_next_run(self):
        self.monitor = Monitor(self.store, fetcher=self.probe, enabled=True, interval=5, cooldown=0)
        before = datetime.now(timezone.utc)
        self.monitor.start()
        self.monitor.start()  # Starting twice must not create a second worker.
        self.wait_until(lambda: self.monitor.next_run_at is not None)
        after = datetime.now(timezone.utc)
        state = self.monitor.state()
        self.assertEqual(self.probe.count(), 1)
        self.assertEqual(state["status"]["freshness"], "fresh")
        self.assertEqual(len(state["attempts"]), 1)
        self.assertTrue(state["schedule"]["enabled"])
        next_run = parse_time(state["schedule"]["next_run_at"])
        self.assertGreaterEqual((next_run - before).total_seconds(), 4.99)
        self.assertLessEqual((next_run - after).total_seconds(), 5.1)

    def test_short_periodic_interval_fetches_again_and_stop_prevents_new_work(self):
        interval = 0.08  # Test constructor interval, not the production CLI minimum/default.
        self.monitor = Monitor(self.store, fetcher=self.probe, enabled=True, interval=interval, cooldown=0)
        self.monitor.start()
        self.wait_until(lambda: self.probe.count() >= 2)
        self.monitor.stop()
        self.monitor._thread.join(2)
        self.assertFalse(self.monitor._thread.is_alive())
        completed = self.probe.count()
        self.assertGreaterEqual(completed, 2)
        with self.probe.lock:
            self.assertGreaterEqual(self.probe.calls[1] - self.probe.calls[0], interval * 0.75)
        time.sleep(interval * 2.5)
        self.assertEqual(self.probe.count(), completed)
        self.assertEqual(len(self.monitor.state()["attempts"]), completed)

    def test_no_auto_does_no_startup_or_periodic_work_but_manual_collect_works(self):
        self.monitor = Monitor(self.store, fetcher=self.probe, enabled=False, interval=0.06, cooldown=0)
        self.monitor.start()
        time.sleep(0.18)
        self.assertIsNone(self.monitor._thread)
        self.assertEqual(self.probe.count(), 0)
        self.assertEqual(self.monitor.state()["attempts"], [])
        self.assertEqual(self.monitor.state()["schedule"], {"enabled": False, "interval_seconds": 0.06, "next_run_at": None})
        state = self.monitor.collect()
        self.assertEqual(self.probe.count(), 1)
        self.assertEqual(state["status"]["freshness"], "fresh")
        self.assertIsNone(state["schedule"]["next_run_at"])
        time.sleep(0.12)
        self.assertEqual(self.probe.count(), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
