import threading

import pytest

from domain_guard import scan_jobs


def test_repeated_scans_remain_available_until_submission_ttl():
    now = 0
    manager = scan_jobs.ScanJobs(lambda domain: {"domain": domain}, clock=lambda: now)
    try:
        ids = []
        for minute in range(15):
            now = 60 * minute
            for index in range(5):
                ids.append(manager.submit(f"example-{minute}-{index}.com", "127.0.0.1"))
                manager.pending.join()
        assert len(manager.retained) == scan_jobs.MAX_RETAINED_RESULTS == 75
        assert not manager.jobs
        now = 899
        assert manager.get(*ids[0])["status"] == "complete"
        now = 900
        with pytest.raises(scan_jobs.ScanError) as expired:
            manager.get(*ids[0])
        assert expired.value.status == 404
        assert manager.get(*ids[-1])["status"] == "complete"
    finally:
        manager.close()


def test_retained_payload_budget_evicts_oldest_and_keeps_admission_open(monkeypatch):
    monkeypatch.setattr(scan_jobs, "MAX_RETAINED_BYTES", 45)
    manager = scan_jobs.ScanJobs(lambda _: {"text": "x" * 27})
    try:
        first = manager.submit("first.com", "127.0.0.1")
        manager.pending.join()
        second = manager.submit("second.com", "127.0.0.1")
        manager.pending.join()
        assert 0 < manager.retained_bytes <= 45
        assert list(manager.retained) == [second[0]]
        for action, credentials in [(manager.get, first), (manager.get, (second[0], "wrong")),
                                    (manager.cancel, (second[0], "wrong"))]:
            with pytest.raises(scan_jobs.ScanError) as denied:
                action(*credentials)
            assert denied.value.status == 404
        assert manager.get(*second)["result"] == {"text": "x" * 27}
        assert manager.cancel(*second)["status"] == "complete"
    finally:
        manager.close()


def test_cancelled_work_keeps_one_worker_and_never_replaces_terminal_state(monkeypatch):
    monkeypatch.setattr(scan_jobs, "MAX_RETAINED_RESULTS", 1)
    entered = threading.Event()
    release = threading.Event()
    calls = []

    def scan(domain, cancel):
        calls.append(domain)
        if(domain == "first.com"):
            entered.set()
            assert release.wait(5)
            assert cancel.is_set()
        return {"domain": domain}

    manager = scan_jobs.ScanJobs(scan, cancellable=True)
    try:
        first = manager.submit("first.com", "127.0.0.1")
        assert entered.wait(3)
        queued = manager.submit("second.com", "127.0.0.1")
        assert manager.cancel(*first)["status"] == "cancelled"
        assert manager.cancel(*queued)["status"] == "cancelled"
        # A cancelled queue entry still occupies its slot until the worker discards it.
        for index in range(3):
            manager.submit(f"waiting-{index}.com", "127.0.0.1")
        with pytest.raises(scan_jobs.ScanError, match="busy"):
            manager.submit("full.com", "127.0.0.2")
        assert calls == ["first.com"]
        assert manager.get(*queued)["result"] is None
        release.set()
        manager.pending.join()
        assert calls == ["first.com", "waiting-0.com", "waiting-1.com", "waiting-2.com"]
        assert len(manager.retained) == 1
        with pytest.raises(scan_jobs.ScanError) as evicted:
            manager.get(*first)
        assert evicted.value.status == 404
    finally:
        release.set()
        manager.close()
