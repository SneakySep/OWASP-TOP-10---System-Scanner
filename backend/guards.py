"""Request guards: optional API-key auth, per-client rate limiting and a
bounded number of concurrent scans.

The scan endpoints spawn a Semgrep subprocess that can run for up to ten
minutes over 500 MB of extracted source. Without a bound, a handful of
concurrent uploads is enough to exhaust the box, so admission control is part
of the product, not an afterthought.

Everything here is in-process and dependency-free on purpose: the deployment
is a single container with no Redis, and a guard that needs infrastructure is
a guard that gets disabled. If this is ever scaled to several replicas, the
rate limiter is the piece to move to a shared store.

Configuration (all optional, all via environment):

``SAST_API_KEY``
    When set, every ``/api/*`` request must send ``X-API-Key`` with this
    value. Unset (the default) leaves the API open, which is what the local
    docker-compose setup wants.
``SAST_RATE_LIMIT``
    Requests allowed per client per window, default ``30``. ``0`` disables
    rate limiting.
``SAST_RATE_WINDOW``
    Window length in seconds, default ``60``.
``SAST_MAX_CONCURRENT_SCANS``
    Simultaneous scans allowed, default ``2``. Extra requests wait up to
    ``SAST_SCAN_QUEUE_TIMEOUT`` seconds and are then rejected with 503.
"""

from __future__ import annotations

import os
import threading
import time
from collections import deque

from fastapi import HTTPException, Request


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        return default


API_KEY = os.environ.get("SAST_API_KEY", "").strip()
RATE_LIMIT = _int_env("SAST_RATE_LIMIT", 30)
RATE_WINDOW = max(1, _int_env("SAST_RATE_WINDOW", 60))
MAX_CONCURRENT_SCANS = max(1, _int_env("SAST_MAX_CONCURRENT_SCANS", 2))
SCAN_QUEUE_TIMEOUT = max(0, _int_env("SAST_SCAN_QUEUE_TIMEOUT", 30))
# X-Forwarded-For is client-controlled unless a trusted reverse proxy sets it.
# Only honour it when the deployment explicitly says a proxy is in front.
TRUST_PROXY_HEADERS = os.environ.get(
    "SAST_TRUST_PROXY_HEADERS", ""
).strip().lower() in {"1", "true", "yes", "on"}
# Safety valve: a botnet with many source addresses must not grow the limiter
# dictionary without bound.
MAX_TRACKED_CLIENTS = 10_000


def client_id(request: Request) -> str:
    """Identity used for rate limiting.

    Behind a trusted proxy every request would otherwise share the proxy's
    address, so the first hop of ``X-Forwarded-For`` wins when enabled. When
    the backend is published directly (the default docker-compose setup), the
    header is ignored: trusting it lets any client choose a fresh bucket key
    and bypass the limit.
    """
    if TRUST_PROXY_HEADERS:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            first = forwarded.split(",")[0].strip()
            if first:
                return first
    return request.client.host if request.client else "unknown"


def require_api_key(request: Request) -> None:
    """Reject the request unless it carries the configured API key.

    A no-op when ``SAST_API_KEY`` is unset, so local development and the
    default docker-compose stack keep working unchanged.
    """
    if not API_KEY:
        return
    supplied = request.headers.get("x-api-key", "")
    # Constant-time compare: the key is a secret, and a timing oracle on a
    # string compare is a free win for an attacker.
    import hmac

    if not hmac.compare_digest(supplied, API_KEY):
        raise HTTPException(status_code=401, detail="Missing or invalid API key.")


class RateLimiter:
    """Sliding-window limiter: at most `limit` hits per `window` seconds.

    A deque of timestamps per client, pruned on every check. Stale client keys
    are swept periodically and the dictionary has a hard cap, so memory stays
    bounded even under a stream of distinct source addresses.
    """

    def __init__(self, limit: int, window: int) -> None:
        self.limit = limit
        self.window = window
        self._hits: dict[str, deque[float]] = {}
        self._last_sweep = time.monotonic()
        self._lock = threading.Lock()

    def _sweep(self, cutoff: float) -> None:
        """Drop buckets that have had no activity within the window.

        Caller holds ``self._lock``.
        """
        stale = [
            key
            for key, hits in self._hits.items()
            if not hits or hits[-1] < cutoff
        ]
        for key in stale:
            del self._hits[key]

    def check(self, key: str) -> None:
        """Record a hit for `key`, raising 429 when the window is full."""
        if self.limit <= 0:
            return
        now = time.monotonic()
        cutoff = now - self.window
        with self._lock:
            if now - self._last_sweep >= self.window:
                self._sweep(cutoff)
                self._last_sweep = now
            if key not in self._hits and len(self._hits) >= MAX_TRACKED_CLIENTS:
                # Evict an arbitrary bucket rather than grow without bound.
                del self._hits[next(iter(self._hits))]
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] < cutoff:
                hits.popleft()
            if len(hits) >= self.limit:
                retry_after = max(1, int(hits[0] + self.window - now) + 1)
                raise HTTPException(
                    status_code=429,
                    detail=(
                        f"Rate limit exceeded: {self.limit} requests per "
                        f"{self.window}s. Retry in {retry_after}s."
                    ),
                    headers={"Retry-After": str(retry_after)},
                )
            hits.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = RateLimiter(RATE_LIMIT, RATE_WINDOW)


class ScanGate:
    """Bounds how many scans run at once; queues the rest briefly.

    A counting semaphore with a timeout rather than an unbounded pool: the
    point is to shed load with a clear 503 instead of letting the machine
    thrash. ``active`` is exposed for the health endpoint.
    """

    def __init__(self, slots: int, queue_timeout: int) -> None:
        self.slots = slots
        self.queue_timeout = queue_timeout
        self._semaphore = threading.BoundedSemaphore(slots)
        self._active = 0
        self._waiting = 0
        self._lock = threading.Lock()

    def __enter__(self) -> "ScanGate":
        with self._lock:
            self._waiting += 1
        acquired = self._semaphore.acquire(timeout=self.queue_timeout)
        with self._lock:
            self._waiting -= 1
            if acquired:
                self._active += 1
        if not acquired:
            raise HTTPException(
                status_code=503,
                detail=(
                    f"Server busy: {self.slots} scan(s) already running. "
                    "Try again shortly."
                ),
                headers={"Retry-After": str(max(1, self.queue_timeout))},
            )
        return self

    def __exit__(self, *exc_info: object) -> None:
        with self._lock:
            self._active = max(0, self._active - 1)
        self._semaphore.release()

    def stats(self) -> dict:
        with self._lock:
            return {
                "slots": self.slots,
                "active": self._active,
                "waiting": self._waiting,
            }


scan_gate = ScanGate(MAX_CONCURRENT_SCANS, SCAN_QUEUE_TIMEOUT)
