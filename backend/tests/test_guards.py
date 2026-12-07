"""Tests for the request guards: API key, rate limiting, scan admission.

These run without semgrep: they exercise the guard layer directly and through
the app for the routes that need no engine.
"""

import threading
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

import guards
from guards import RateLimiter, ScanGate


# --- rate limiting ---------------------------------------------------------


def test_rate_limiter_allows_up_to_the_limit() -> None:
    limiter = RateLimiter(limit=3, window=60)
    for _ in range(3):
        limiter.check("client-a")  # must not raise


def test_rate_limiter_rejects_past_the_limit_with_retry_after() -> None:
    limiter = RateLimiter(limit=2, window=60)
    limiter.check("client-a")
    limiter.check("client-a")
    with pytest.raises(HTTPException) as excinfo:
        limiter.check("client-a")
    assert excinfo.value.status_code == 429
    assert "Retry-After" in (excinfo.value.headers or {})


def test_rate_limiter_buckets_are_per_client() -> None:
    limiter = RateLimiter(limit=1, window=60)
    limiter.check("client-a")
    limiter.check("client-b")  # a different client has its own budget
    with pytest.raises(HTTPException):
        limiter.check("client-a")


def test_rate_limiter_zero_disables_limiting() -> None:
    limiter = RateLimiter(limit=0, window=60)
    for _ in range(50):
        limiter.check("client-a")


def test_rate_limiter_window_expiry(monkeypatch) -> None:
    """Hits older than the window are pruned, so the client recovers."""
    limiter = RateLimiter(limit=1, window=10)
    clock = {"now": 1000.0}
    monkeypatch.setattr(guards.time, "monotonic", lambda: clock["now"])
    limiter.check("client-a")
    with pytest.raises(HTTPException):
        limiter.check("client-a")
    clock["now"] += 11
    limiter.check("client-a")  # window passed, allowed again


def test_rate_limiter_sweeps_stale_client_buckets(monkeypatch) -> None:
    """Idle keys are removed, so spoofed/high-churn clients cannot leak memory."""
    limiter = RateLimiter(limit=5, window=10)
    clock = {"now": 1000.0}
    monkeypatch.setattr(guards.time, "monotonic", lambda: clock["now"])
    limiter._last_sweep = clock["now"]
    limiter.check("client-a")
    clock["now"] += 11
    limiter.check("client-b")
    assert "client-a" not in limiter._hits


def test_client_id_ignores_forwarded_for_without_a_trusted_proxy(monkeypatch) -> None:
    request = SimpleNamespace(
        headers={"x-forwarded-for": "203.0.113.9"},
        client=SimpleNamespace(host="10.0.0.1"),
    )
    monkeypatch.setattr(guards, "TRUST_PROXY_HEADERS", False)
    assert guards.client_id(request) == "10.0.0.1"

    monkeypatch.setattr(guards, "TRUST_PROXY_HEADERS", True)
    assert guards.client_id(request) == "203.0.113.9"


def test_rate_limiter_is_thread_safe() -> None:
    """Concurrent checks must not exceed the limit."""
    limiter = RateLimiter(limit=10, window=60)
    allowed = []
    lock = threading.Lock()

    def worker() -> None:
        try:
            limiter.check("shared")
            with lock:
                allowed.append(1)
        except HTTPException:
            pass

    threads = [threading.Thread(target=worker) for _ in range(40)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(allowed) == 10


# --- scan admission -------------------------------------------------------


def test_scan_gate_bounds_concurrency() -> None:
    gate = ScanGate(slots=1, queue_timeout=0)
    with gate:
        assert gate.stats()["active"] == 1
        with pytest.raises(HTTPException) as excinfo:
            with gate:
                pass
        assert excinfo.value.status_code == 503
    assert gate.stats()["active"] == 0


def test_scan_gate_releases_on_exception() -> None:
    gate = ScanGate(slots=1, queue_timeout=0)
    with pytest.raises(ValueError):
        with gate:
            raise ValueError("boom")
    # The slot must be free again.
    with gate:
        assert gate.stats()["active"] == 1


def test_scan_gate_reports_waiting() -> None:
    gate = ScanGate(slots=1, queue_timeout=0)
    assert gate.stats() == {"slots": 1, "active": 0, "waiting": 0}


# --- API key, through the app --------------------------------------------


def test_api_key_enforced_when_configured(client, monkeypatch) -> None:
    monkeypatch.setattr(guards, "API_KEY", "s3cret")
    assert client.get("/api/remediation").status_code == 401
    assert client.get(
        "/api/remediation", headers={"X-API-Key": "wrong"}
    ).status_code == 401
    assert client.get(
        "/api/remediation", headers={"X-API-Key": "s3cret"}
    ).status_code == 200


def test_api_key_unset_leaves_the_api_open(client, monkeypatch) -> None:
    monkeypatch.setattr(guards, "API_KEY", "")
    assert client.get("/api/remediation").status_code == 200


def test_cors_preflight_is_exempt_from_api_key_auth(client, monkeypatch) -> None:
    """The browser's preflight carries no key; CORS must still answer it."""
    monkeypatch.setattr(guards, "API_KEY", "s3cret")
    response = client.options(
        "/api/scan",
        headers={
            "Origin": "http://localhost:3001",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "x-api-key",
        },
    )
    assert response.status_code == 200
    assert (
        response.headers["access-control-allow-origin"] == "http://localhost:3001"
    )

    # Guard rejections must carry CORS headers too, or the browser hides the
    # real 401 behind a CORS error.
    unauthorized = client.get(
        "/api/remediation", headers={"Origin": "http://localhost:3001"}
    )
    assert unauthorized.status_code == 401
    assert (
        unauthorized.headers["access-control-allow-origin"]
        == "http://localhost:3001"
    )


def test_failed_api_key_attempts_are_rate_limited(client, monkeypatch) -> None:
    monkeypatch.setattr(guards, "API_KEY", "s3cret")
    monkeypatch.setattr(guards.rate_limiter, "limit", 1)
    guards.rate_limiter.reset()
    try:
        assert client.get("/api/remediation").status_code == 401
        assert client.get("/api/remediation").status_code == 429
    finally:
        guards.rate_limiter.reset()


def test_health_is_exempt_from_auth_and_rate_limits(client, monkeypatch) -> None:
    monkeypatch.setattr(guards, "API_KEY", "s3cret")
    monkeypatch.setattr(guards.rate_limiter, "limit", 1)
    guards.rate_limiter.reset()
    for _ in range(5):
        assert client.get("/api/health").status_code == 200
    guards.rate_limiter.reset()


def test_rate_limit_applies_through_the_app(client, monkeypatch) -> None:
    monkeypatch.setattr(guards, "API_KEY", "")
    monkeypatch.setattr(guards.rate_limiter, "limit", 2)
    guards.rate_limiter.reset()
    try:
        assert client.get("/api/remediation").status_code == 200
        assert client.get("/api/remediation").status_code == 200
        assert client.get("/api/remediation").status_code == 429
    finally:
        guards.rate_limiter.reset()
