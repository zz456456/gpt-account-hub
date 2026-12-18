"""Per-thread cancellation for standalone jobs."""
import threading
import time
_THREAD_CTX = threading.local()
class StopRequested(RuntimeError):
    pass


class StopSignal:
    def __init__(self, *events):
        self.events = events

    def is_set(self):
        return any(event.is_set() for event in self.events)

def check_stop_requested():
    event = getattr(_THREAD_CTX, "stop_event", None)
    if event is not None and event.is_set():
        raise StopRequested("任务已停止")

def sleep(seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        check_stop_requested()
        time.sleep(min(0.25, max(0, deadline - time.monotonic())))
