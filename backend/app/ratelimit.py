import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request


class RateLimit:
    """Pembatas sederhana per-IP+path di memori (cukup untuk 1 proses)."""

    def __init__(self, limit: int, window: int):
        self.limit, self.window = limit, window
        self.hits: dict[str, deque] = defaultdict(deque)

    def __call__(self, request: Request) -> None:
        key = f"{request.client.host if request.client else '?'}:{request.url.path}"
        now = time.monotonic()
        q = self.hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            raise HTTPException(429, "Terlalu banyak permintaan. Coba lagi sebentar.")
        q.append(now)
