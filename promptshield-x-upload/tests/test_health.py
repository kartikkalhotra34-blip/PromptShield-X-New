"""Health check tests for PromptShield FastAPI backend."""

from backend.main import app, health_check


def test_health_endpoint_returns_ok() -> None:
    """Verify health_check returns expected service metadata and /health route exists."""
    payload = health_check()
    assert payload["status"] == "ok"
    assert "PromptShield" in payload["service"]
    assert "timestamp" in payload
    route_paths = {route.path for route in app.routes}
    assert "/health" in route_paths
