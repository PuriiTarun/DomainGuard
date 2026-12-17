"""Bounded, short-lived local scan jobs."""
import json
import queue
import secrets
import threading
import time
from domain_guard.validation import normalize_domain
from domain_guard.results import MAX_RESULT_BYTES
from domain_guard.worker import encode_result

QUEUE_SIZE = 4
RESULT_TTL = 900
RATE_WINDOW = 60
CLIENT_LIMIT = 5
MAX_RETAINED_RESULTS = CLIENT_LIMIT * (RESULT_TTL // RATE_WINDOW)
MAX_RETAINED_BYTES = 32 * MAX_RESULT_BYTES

class ScanError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status

class ScanJobs:
    def __init__(self, scanner, *, clock=time.monotonic, cancellable=False):
        self.scanner = scanner
        self.clock = clock
        self.cancellable = cancellable
        self.closed = threading.Event()
        self.jobs = {}
        self.retained = {}
        self.retained_bytes = 0
        self.events = []
        self.pending = queue.Queue(maxsize=QUEUE_SIZE)
        self.lock = threading.Lock()
        self.worker = threading.Thread(target=self._work, daemon=True)
        self.worker.start()

    def _clean(self, now):
        for scan_id, job in list(self.jobs.items()):
            if(now - job["created"] >= RESULT_TTL):
                job["cancel"].set()
                del self.jobs[scan_id]
        for scan_id, job in list(self.retained.items()):
            if(now - job["created"] >= RESULT_TTL):
                self._remove_retained(scan_id)
        self.events = [event for event in self.events if now - event[0] < RATE_WINDOW]

    def _remove_retained(self, scan_id):
        job = self.retained.pop(scan_id)
        self.retained_bytes -= len(job["result"] or b"")

    def _finish(self, scan_id, status, result=None, error=None):
        job = self.jobs.pop(scan_id)
        job.pop("cancel")
        job.update(status=status, result=result, error=error)
        self.retained[scan_id] = job
        self.retained_bytes += len(result or b"")
        while(len(self.retained) > MAX_RETAINED_RESULTS or self.retained_bytes > MAX_RETAINED_BYTES):
            self._remove_retained(next(iter(self.retained)))

    def submit(self, domain, client):
        domain = normalize_domain(domain)
        now = self.clock()
        with self.lock:
            self._clean(now)
            if(self.closed.is_set()):
                raise ScanError(503, "Scanner is closed")
            if(self.pending.full()):
                raise ScanError(503, "Scanner is busy")
            if(sum(1 for _, source, _ in self.events if source == client) >= CLIENT_LIMIT):
                raise ScanError(429, "Request limit reached")
            if(sum(1 for _, _, name in self.events if name == domain) >= 3):
                raise ScanError(429, "Domain request limit reached")
            if(len(self.events) >= 20):
                raise ScanError(429, "Request limit reached")
            if(any(job["domain"] == domain and job["status"] in ("queued", "running") for job in self.jobs.values())):
                raise ScanError(429, "Domain scan already in progress")
            scan_id = secrets.token_urlsafe(18)
            token = secrets.token_urlsafe(32)
            self.jobs[scan_id] = {"id": scan_id, "token": token, "domain": domain, "created": now,
                                  "status": "queued", "result": None, "error": None, "cancel": threading.Event()}
            self.events.append((now, client, domain))
            self.pending.put_nowait(scan_id)
        return scan_id, token

    def _authorized(self, scan_id, token):
        job = self.jobs.get(scan_id) or self.retained.get(scan_id)
        if(job is None or not isinstance(token, str) or not token.isascii() or not secrets.compare_digest(job["token"], token)):
            raise ScanError(404, "Scan not found")
        return job

    def get(self, scan_id, token):
        with self.lock:
            self._clean(self.clock())
            job = self._authorized(scan_id, token)
            response = {key: job[key] for key in ("id", "domain", "status", "result", "error")}
        if(response["result"] is not None):
            response["result"] = json.loads(response["result"])
        return response

    def cancel(self, scan_id, token):
        with self.lock:
            self._clean(self.clock())
            job = self._authorized(scan_id, token)
            if(scan_id in self.jobs):
                job["cancel"].set()
                self._finish(scan_id, "cancelled")
            response = {key: job[key] for key in ("id", "domain", "status", "result", "error")}
        if(response["result"] is not None):
            response["result"] = json.loads(response["result"])
        return response

    def close(self):
        with self.lock:
            self.closed.set()
            for scan_id, job in list(self.jobs.items()):
                job["cancel"].set()
                self._finish(scan_id, "cancelled")
        self.worker.join(timeout=2)

    def _work(self):
        while not self.closed.is_set():
            try:
                scan_id = self.pending.get(timeout=0.25)
            except queue.Empty:
                with self.lock:
                    self._clean(self.clock())
                continue
            try:
                with self.lock:
                    job = self.jobs.get(scan_id)
                    if(job is None or job["status"] != "queued"):
                        continue
                    job["status"] = "running"
                    domain = job["domain"]
                    cancel = job["cancel"]
                try:
                    encoded = encode_result(self.scanner(domain, cancel) if self.cancellable else self.scanner(domain))
                except Exception:
                    with self.lock:
                        self._clean(self.clock())
                        job = self.jobs.get(scan_id)
                        if(job is not None and job["status"] == "running"):
                            self._finish(scan_id, "failed", error="Scan could not be completed")
                else:
                    with self.lock:
                        self._clean(self.clock())
                        job = self.jobs.get(scan_id)
                        if(job is not None and job["status"] == "running"):
                            self._finish(scan_id, "complete", result=encoded)
                    del encoded
            finally:
                self.pending.task_done()
