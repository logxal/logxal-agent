from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import threading

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from collectors.logs import LogFileHandler


class _DummyQueue:
    def __init__(self) -> None:
        self.items: list[dict] = []
        self._event = threading.Event()
        self._lock = threading.Lock()

    async def put(self, item: dict) -> None:
        with self._lock:
            self.items.append(item)
        self._event.set()

    def wait_one(self, timeout: float = 2.0) -> dict:
        if not self._event.wait(timeout):
            raise AssertionError("timed out waiting for incident")
        with self._lock:
            return dict(self.items[-1])


def _start_loop(loop: asyncio.AbstractEventLoop) -> threading.Thread:
    t = threading.Thread(target=loop.run_forever, daemon=True)
    t.start()
    return t


def test_log_error_includes_process_name():
    loop = asyncio.new_event_loop()
    t = _start_loop(loop)
    try:
        q = _DummyQueue()
        fd, path = tempfile.mkstemp(prefix="logxal_test_", suffix=".log")
        os.close(fd)

        handler = LogFileHandler(
            [path],
            q,
            loop,
            resolve_process_name=lambda _: "nginx",
        )

        with open(path, "a", encoding="utf-8") as f:
            f.write("ERROR upstream connect() failed (111: Connection refused)\n")

        handler._process_file(path)
        incident = q.wait_one()
        assert incident.get("type") == "log_error"
        assert incident.get("process_name") == "nginx"
    finally:
        loop.call_soon_threadsafe(loop.stop)
        t.join(timeout=2)
        loop.close()
