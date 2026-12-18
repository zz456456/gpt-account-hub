"""Persistent token checks with bounded retries and login recovery."""
import logging
import threading
import time

from storage import BUSY

logger = logging.getLogger(__name__)


class TokenMonitor:
    def __init__(self, jobs):
        self.jobs, self.store = jobs, jobs.store
        self.lock = threading.RLock()
        self.wake = threading.Event()
        self.thread = None
        self.config = self.store.get_setting("token_monitor", {
            "enabled":False, "interval_minutes":30, "started_at":0,
        })
        self.error = ""

    def start(self):
        self.thread = threading.Thread(target=self._loop, name="token-monitor", daemon=True)
        self.thread.start()
        self.wake.set()

    def close(self):
        self.wake.set()
        if self.thread is not None:
            self.thread.join(timeout=5)

    @staticmethod
    def _eligible(row):
        return bool(row.get("access_token")) and not row.get("pending") and (
            row.get("email_change") or {}).get("stage") not in {"unknown", "verifying"}

    def _due_at(self, row):
        return max(self.config["started_at"], row.get("token_check_attempted_at") or 0) + self.config["interval_minutes"] * 60

    def status(self):
        with self.lock:
            rows = [row for row in self.store.list() if self._eligible(row)]
            next_run = min((self._due_at(row) for row in rows), default=None) if self.config["enabled"] else None
            return dict(enabled=self.config["enabled"], interval_minutes=self.config["interval_minutes"],
                        next_run_at=next_run, tracked_accounts=len(rows), error=self.error)

    def configure(self, data):
        if not isinstance(data, dict) or set(data) != {"enabled", "interval_minutes"}:
            raise ValueError("请提供 enabled 和 interval_minutes 字段")
        if type(data["enabled"]) is not bool:
            raise ValueError("enabled 必须是布尔值")
        if type(data["interval_minutes"]) is not int or not 1 <= data["interval_minutes"] <= 1440:
            raise ValueError("检查间隔必须为 1–1440 分钟的整数")
        with self.lock:
            config = dict(data, started_at=time.time() - data["interval_minutes"] * 60)
            self.store.set_setting("token_monitor", config)
            self.config = config
            self.error = ""
            result = self.status()
        self.wake.set()
        return result

    def run_due(self):
        with self.lock:
            if not self.config["enabled"] or self.jobs.closing.is_set():
                return []
            now = time.time()
            rows = sorted(self.store.list(), key=lambda row: row.get("token_check_attempted_at") or 0)
            started = []
            for row in rows:
                if self.jobs.closing.is_set():
                    break
                if not self._eligible(row) or row.get("status") in BUSY or self._due_at(row) > now:
                    continue
                with self.jobs.lock:
                    if len(self.jobs.jobs) >= self.jobs.queue_limit:
                        break
                    if row["id"] in self.jobs.jobs:
                        continue
                    try:
                        started.append(self.jobs.enqueue(row["id"], "token_check")["id"])
                    except ValueError:
                        # The account can change between the snapshot and claim.
                        continue
            return started

    def _loop(self):
        while not self.jobs.closing.is_set():
            self.wake.wait(timeout=5)
            self.wake.clear()
            if self.jobs.closing.is_set():
                break
            try:
                self.run_due()
                self.error = ""
            except Exception:
                self.error = "定时检查调度未完成，请检查服务日志"
                logger.exception("Token monitor scheduling failed")
