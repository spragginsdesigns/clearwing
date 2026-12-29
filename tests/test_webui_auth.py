"""Authentication and metrics regressions for the web UI backend."""

import uuid
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import clearwing.ui.web.app as web_app
from clearwing.observability import MetricsCollector
from clearwing.ui.web.app import create_app

# Generated per run, so there is no key in the repository to mistake for a real one.
API_KEY = uuid.uuid4().hex
AUTH = {"X-API-Key": API_KEY}
INDEX_HTML = Path(web_app.__file__).parent / "static" / "index.html"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("CLEARWING_WEB_API_KEY", API_KEY)
    return TestClient(create_app())


@pytest.fixture
def disclosure_workflow():
    """Replace the disclosure database and workflow so no request touches disk."""
    with (
        patch("clearwing.sourcehunt.disclosure_db.DisclosureDB"),
        patch("clearwing.sourcehunt.disclosure_workflow.DisclosureWorkflow") as workflow_class,
    ):
        workflow = workflow_class.return_value
        workflow.send_disclosure.return_value = {"email": "..."}
        yield workflow


class TestDisclosureMutationsRequireApiKey:
    @pytest.mark.parametrize("action", ["validate", "reject", "send"])
    def test_rejects_request_without_key(self, client, disclosure_workflow, action):
        response = client.post(f"/api/disclosure/finding-1/{action}", json={})

        assert response.status_code == 401
        assert disclosure_workflow.method_calls == []

    @pytest.mark.parametrize("action", ["validate", "reject", "send"])
    def test_rejects_request_with_wrong_key(self, client, disclosure_workflow, action):
        response = client.post(
            f"/api/disclosure/finding-1/{action}", json={}, headers={"X-API-Key": "wrong"}
        )

        assert response.status_code == 401
        assert disclosure_workflow.method_calls == []

    def test_validate_runs_with_key(self, client, disclosure_workflow):
        response = client.post(
            "/api/disclosure/finding-1/validate",
            json={"reviewer": "alice", "notes": "reproduced"},
            headers=AUTH,
        )

        assert response.status_code == 200
        assert response.json() == {"status": "validated", "finding_id": "finding-1"}
        disclosure_workflow.validate.assert_called_once_with("finding-1", "alice", "reproduced")

    def test_reject_runs_with_key(self, client, disclosure_workflow):
        response = client.post(
            "/api/disclosure/finding-1/reject",
            json={"reviewer": "alice", "reason": "duplicate"},
            headers=AUTH,
        )

        assert response.status_code == 200
        disclosure_workflow.reject.assert_called_once_with("finding-1", "alice", "duplicate")

    def test_send_runs_with_key(self, client, disclosure_workflow):
        response = client.post("/api/disclosure/finding-1/send", json={}, headers=AUTH)

        assert response.status_code == 200
        assert response.json()["status"] == "sent"
        disclosure_workflow.send_disclosure.assert_called_once()


class TestReadRoutesRequireApiKey:
    """Targets, findings, disclosures and attack-surface data are not public."""

    READ_ROUTES = [
        "/api/sessions",
        "/api/sessions/abc",
        "/api/disclosure/queue",
        "/api/disclosure/status",
        "/api/asm/scopes",
        "/api/asm/scopes/corp/assets",
    ]

    @pytest.mark.parametrize("path", READ_ROUTES)
    def test_rejects_missing_and_wrong_key(self, client, path):
        with (
            patch("clearwing.data.memory.SessionStore") as sessions,
            patch("clearwing.sourcehunt.disclosure_db.DisclosureDB") as disclosures,
            patch("clearwing.asm.assets.AssetStore") as assets,
        ):
            assert client.get(path).status_code == 401
            assert client.get(path, headers={"X-API-Key": "wrong"}).status_code == 401

        for store in (sessions, disclosures, assets):
            store.assert_not_called()

    def test_reads_run_with_key(self, client):
        with (
            patch("clearwing.sourcehunt.disclosure_db.DisclosureDB") as disclosures,
            patch("clearwing.asm.assets.AssetStore") as assets,
        ):
            disclosures.return_value.get_queue.return_value = [{"id": "finding-1"}]
            assets.return_value.scopes.return_value = []

            queue = client.get("/api/disclosure/queue", headers=AUTH)
            scopes = client.get("/api/asm/scopes", headers=AUTH)

        assert (queue.status_code, queue.json()) == (200, [{"id": "finding-1"}])
        assert (scopes.status_code, scopes.json()) == (200, [])

    def test_only_the_listed_routes_are_public(self, client):
        """A new route must either ask for the key or be added here on purpose."""
        public = {
            "/",
            "/api/health",
            "/api/metrics",
            "/api/metrics/prometheus",
        }
        unprotected = {
            route.path
            for route in client.app.routes
            if isinstance(route, APIRoute)
            and "require_api_key" not in {d.call.__name__ for d in route.dependant.dependencies}
        }

        assert unprotected == public

    @pytest.mark.parametrize("path", READ_ROUTES)
    def test_nothing_is_served_when_no_key_is_configured(self, monkeypatch, path):
        monkeypatch.delenv("CLEARWING_WEB_API_KEY", raising=False)
        client = TestClient(create_app())

        for headers in ({}, {"X-API-Key": ""}, {"X-API-Key": "anything"}):
            assert client.get(path, headers=headers).status_code in (404, 503)


class TestApiKeyComparison:
    def test_non_ascii_key_is_rejected_not_crashed(self, client):
        response = client.get("/api/operate/abc", headers={"X-API-Key": "clé".encode("latin-1")})

        assert response.status_code == 401


class TestWebSocketFirstMessageAuth:
    """A browser cannot set headers on a WebSocket, so it authenticates in-band."""

    def test_valid_first_message_authenticates(self, client):
        with client.websocket_connect("/ws/agent") as ws:
            ws.send_json({"type": "auth", "api_key": API_KEY})

            assert ws.receive_json() == {"type": "authenticated"}

    def test_session_starts_after_in_band_auth(self, client):
        with (
            patch("clearwing.ui.web.app.create_agent", return_value=MagicMock()),
            client.websocket_connect("/ws/agent") as ws,
        ):
            ws.send_json({"type": "auth", "api_key": API_KEY})
            ws.receive_json()
            ws.send_json({"type": "start", "target": "10.0.0.1", "model": "test-model"})
            started = ws.receive_json()

        assert started["type"] == "started"
        assert started["target"] == "10.0.0.1"

    @pytest.mark.parametrize(
        "first_message",
        [
            {"type": "auth", "api_key": "wrong"},
            {"type": "auth"},
            {"type": "auth", "api_key": 12345},
            {"type": "auth", "api_key": "clé"},
            {"type": "start", "target": "10.0.0.1"},
            ["auth", API_KEY],
        ],
    )
    def test_invalid_first_message_closes_with_policy_violation(self, client, first_message):
        with patch("clearwing.ui.web.app.create_agent") as create_agent:
            with client.websocket_connect("/ws/agent") as ws:
                ws.send_json(first_message)
                with pytest.raises(WebSocketDisconnect) as closed:
                    ws.receive_json()

        assert closed.value.code == 1008
        create_agent.assert_not_called()

    def test_malformed_first_message_closes_with_policy_violation(self, client):
        with client.websocket_connect("/ws/agent") as ws:
            ws.send_text("not json")
            with pytest.raises(WebSocketDisconnect) as closed:
                ws.receive_json()

        assert closed.value.code == 1008

    def test_binary_first_message_closes_with_policy_violation(self, client):
        with client.websocket_connect("/ws/agent") as ws:
            ws.send_bytes(b"\x00\x01")
            with pytest.raises(WebSocketDisconnect) as closed:
                ws.receive_json()

        assert closed.value.code == 1008

    def test_silent_client_is_closed_after_timeout(self, client, monkeypatch):
        monkeypatch.setattr(web_app, "WS_AUTH_TIMEOUT_SECONDS", 0.05)

        with client.websocket_connect("/ws/agent") as ws:
            with pytest.raises(WebSocketDisconnect) as closed:
                ws.receive_json()

        assert closed.value.code == 1008

    def test_wrong_handshake_key_is_refused_before_accept(self, client):
        with pytest.raises(WebSocketDisconnect) as closed:
            with client.websocket_connect("/ws/agent", headers={"X-API-Key": "wrong"}):
                pass

        assert closed.value.code == 1008

    @pytest.mark.parametrize(
        ("query", "headers"),
        [
            (f"api_key={API_KEY}", {}),
            ("api_key=wrong", {}),
            ("api_key=", {}),
            (f"api_key={API_KEY}", AUTH),
        ],
    )
    def test_query_key_is_refused_before_accept(self, client, query, headers):
        with patch("clearwing.ui.web.app.create_agent") as create_agent:
            with pytest.raises(WebSocketDisconnect) as closed:
                with client.websocket_connect(f"/ws/agent?{query}", headers=headers):
                    pass

        assert closed.value.code == 1008
        create_agent.assert_not_called()

    def test_handshake_header_still_authenticates(self, client):
        with (
            patch("clearwing.ui.web.app.create_agent", return_value=MagicMock()),
            client.websocket_connect("/ws/agent", headers=AUTH) as ws,
        ):
            ws.send_json({"type": "start", "target": "10.0.0.1"})

            assert ws.receive_json()["type"] == "started"


class TestFrontendWebSocketHandshake:
    """The page cannot be executed here, so pin the protocol it must speak."""

    def test_page_sends_the_web_api_key_as_the_first_message(self):
        page = INDEX_HTML.read_text(encoding="utf-8")

        assert 'id="web-api-key"' in page
        assert "type: 'auth'" in page
        assert "case 'authenticated'" in page

    def test_page_does_not_put_the_key_in_the_url(self):
        page = INDEX_HTML.read_text(encoding="utf-8")

        assert "api_key=" not in page


class TestPrometheusEndpoint:
    def test_reports_the_cost_tracker_totals_without_otlp_export(self, client):
        with patch("clearwing.observability.telemetry.CostTracker") as tracker:
            tracker.return_value.get_summary.return_value = MagicMock(
                input_tokens=1000, output_tokens=200, tool_calls=3, total_cost_usd=0.25
            )
            response = client.get("/api/metrics/prometheus")

        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/plain; version=0.0.4")
        assert response.text == (
            "# TYPE input_tokens_total counter\n"
            "input_tokens_total 1000.0\n"
            "# TYPE output_tokens_total counter\n"
            "output_tokens_total 200.0\n"
            "# TYPE tool_calls_total counter\n"
            "tool_calls_total 3.0\n"
            "# TYPE total_cost_usd gauge\n"
            "total_cost_usd 0.25\n"
        )

    def test_serves_the_event_bus_collector_with_otlp_export(self, monkeypatch):
        collector = MetricsCollector()
        collector.increment("tool_calls_total", labels={"tool": "scan_ports"})
        collector.set_gauge("cost_usd_total", 0.25)
        integration = MagicMock(metrics=collector)
        monkeypatch.setenv("CLEARWING_WEB_API_KEY", API_KEY)
        monkeypatch.setattr(
            web_app.ObservabilityIntegration,
            "bootstrap_from_env",
            classmethod(lambda cls: integration),
        )

        response = TestClient(create_app()).get("/api/metrics/prometheus")

        assert response.text == (
            "# TYPE tool_calls_total counter\n"
            'tool_calls_total{tool="scan_ports"} 1.0\n'
            "# TYPE cost_usd_total gauge\n"
            "cost_usd_total 0.25\n"
        )
