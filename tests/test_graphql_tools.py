"""GraphQL tools: detect an endpoint, read its schema, observe batching, aliases and depth.

Every request goes to a server started by the test on 127.0.0.1. The fixture
answers the handful of queries the tools send the way a GraphQL server does,
with switches for introspection, batching, an alias limit and a depth limit.
Servers that answer everything the same way must not be reported as GraphQL.
"""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from clearwing.agent.tools.recon import finding_check_tools, graphql_tools
from clearwing.agent.tools.recon.finding_check_tools import record_http_finding, replay_finding
from clearwing.agent.tools.recon.graphql_tools import graphql_probe, graphql_test_limits
from clearwing.agent.tools.recon.proxy_tools import _proxy_history

INTROSPECTION_TYPES = [
    {"name": "__Schema", "kind": "OBJECT", "fields": [{"name": "types"}, {"name": "queryType"}]},
    {"name": "__Type", "kind": "OBJECT", "fields": [{"name": "name"}, {"name": "fields"}]},
]
APP_TYPES = [
    {"name": "Query", "kind": "OBJECT", "fields": [{"name": "me"}, {"name": "user"}]},
    {"name": "User", "kind": "OBJECT", "fields": [{"name": "id"}, {"name": "email"}]},
    {"name": "String", "kind": "SCALAR", "fields": None},
]
STATIC_GRAPHQL_LOOKALIKE = json.dumps(
    {
        "data": {
            "__typename": "Query",
            "__schema": {"queryType": {"name": "Query", "kind": "OBJECT"}},
        }
    }
)
ALIASED_TYPENAMES = re.compile(r"\{(\w+:__typename ?)+\}")


class _GraphQLServer(ThreadingHTTPServer):
    """A local stand-in for a GraphQL endpoint. ``mode`` picks what kind of server it is.

    graphql: answers GraphQL queries, within the switches below.
    static:  answers every request with the same GraphQL-looking JSON.
    html:    answers every request with a 200 HTML page.
    echo:    answers every request with the request body.
    """

    mode = "graphql"
    introspection = True
    introspection_stub = False
    # all: run every operation of an array. refuse: answer an array with 400.
    # first_only: take the array but run only its first operation.
    batching = "all"
    max_aliases: int | None = None
    max_depth: int | None = None
    types = APP_TYPES + INTROSPECTION_TYPES

    def stop(self) -> None:
        self.shutdown()
        self.server_close()

    def execute(self, query: str) -> dict:
        """Answer one of the queries the tools send, or refuse it like a real server."""
        depth = _brace_depth(query)
        if self.max_depth is not None and depth > self.max_depth:
            return _errors(f"Query depth {depth} exceeds the maximum of {self.max_depth}")
        if query == "{__typename}":
            return {"data": {"__typename": "Query"}}
        if ALIASED_TYPENAMES.fullmatch(query):
            aliases = [field.split(":")[0] for field in query.strip("{}").split()]
            if self.max_aliases is not None and len(aliases) > self.max_aliases:
                return _errors(f"Too many aliases: {len(aliases)}")
            return {"data": dict.fromkeys(aliases, "Query")}
        if query.startswith(("{__schema", "{__type(")):
            return self._introspect(query)
        return _errors("Cannot query that field")

    def _introspect(self, query: str) -> dict:
        if not self.introspection:
            return _errors("GraphQL introspection is not allowed")
        if self.introspection_stub:
            return {"data": {"__schema": None, "__type": None}}
        if query == "{__schema{queryType{name kind}}}":
            return {"data": {"__schema": {"queryType": {"name": "Query", "kind": "OBJECT"}}}}
        if query == "{__schema{types{name kind fields{name}}}}":
            return {"data": {"__schema": {"types": self.types}}}
        if query == '{__type(name:"__Type"){name}}':
            return {"data": {"__type": {"name": "__Type"}}}
        if query.startswith('{__type(name:"__Type"){fields{type{'):
            return {"data": {"__type": {"fields": [{"type": {"ofType": None}}]}}}
        return _errors("Cannot query that field")


def _errors(message: str) -> dict:
    return {"errors": [{"message": message}]}


def _brace_depth(query: str) -> int:
    depth = deepest = 0
    for char in query:
        if char == "{":
            depth += 1
            deepest = max(deepest, depth)
        elif char == "}":
            depth -= 1
    return deepest


class _GraphQLHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        server = self.server
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8")
        if server.mode == "static":
            self._reply(200, STATIC_GRAPHQL_LOOKALIKE)
        elif server.mode == "html":
            self._reply(200, "<html>Welcome</html>", content_type="text/html")
        elif server.mode == "echo":
            self._reply(200, body)
        else:
            self._answer_graphql(body)

    def _answer_graphql(self, body: str) -> None:
        server = self.server
        try:
            payload = json.loads(body)
        except ValueError:
            self._reply(400, json.dumps(_errors("The request body is not JSON")))
            return

        if isinstance(payload, list):
            if server.batching == "refuse":
                self._reply(400, json.dumps(_errors("Batched queries are not supported")))
                return
            operations = payload[:1] if server.batching == "first_only" else payload
            results = [server.execute(operation.get("query", "")) for operation in operations]
            self._reply(200, json.dumps(results))
        elif isinstance(payload, dict) and isinstance(payload.get("query"), str):
            self._reply(200, json.dumps(server.execute(payload["query"])))
        else:
            self._reply(400, json.dumps(_errors("Must provide a query string")))

    def _reply(self, status: int, body: str, content_type: str = "application/json") -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args) -> None:
        """Keep the test output free of access-log lines."""


@pytest.fixture
def endpoint():
    server = _GraphQLServer(("127.0.0.1", 0), _GraphQLHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    server.url = f"http://127.0.0.1:{server.server_address[1]}/graphql"
    yield server
    server.stop()
    thread.join(timeout=5)


@pytest.fixture(autouse=True)
def clean_shared_state():
    """The proxy history and the recorded findings are module-level; reset both."""
    _proxy_history.clear()
    finding_check_tools._recorded_findings.clear()
    yield
    _proxy_history.clear()
    finding_check_tools._recorded_findings.clear()


def _probe(endpoint) -> dict:
    return graphql_probe.invoke({"url": endpoint.url})


def _limits(endpoint) -> dict:
    return graphql_test_limits.invoke({"url": endpoint.url})


class TestGraphQLProbe:
    def test_endpoint_with_introspection_is_detected_and_summarized(self, endpoint):
        result = _probe(endpoint)

        assert result["status"] == "graphql_detected"
        assert result["is_graphql"] is True
        assert result["introspection_enabled"] is True
        # The two "__" types belong to introspection and are not counted.
        assert result["schema"] == {
            "type_count": 3,
            "field_count": 4,
            "type_names": ["Query", "User", "String"],
            "query_fields": ["me", "user"],
            "names_limited_to": 50,
        }
        assert "root query type 'Query' of kind OBJECT" in result["evidence"]
        assert _proxy_history.count == 4
        assert {entry.method for entry in _proxy_history.get_all()} == {"POST"}

    def test_finding_check_records_and_replays(self, endpoint):
        check = _probe(endpoint)["finding_check"]

        finding = record_http_finding.invoke(check)
        assert finding["evidence_level"] == "observed"
        assert finding["severity"] == "low"
        # "OBJECT" is not in the query, so an echoing server could not produce it.
        assert finding["last_check"]["expectation_text_in_request"] is False

        replayed = replay_finding.invoke({"finding_id": finding["id"]})
        assert replayed["evidence_level"] == "reproduced"

    def test_recorded_finding_stops_passing_once_introspection_is_disabled(self, endpoint):
        finding = record_http_finding.invoke(_probe(endpoint)["finding_check"])

        endpoint.introspection = False
        replayed = replay_finding.invoke({"finding_id": finding["id"]})
        assert replayed["last_check"]["passed"] is False
        assert replayed["evidence_level"] == "observed"

    def test_disabled_introspection_is_reported_as_disabled(self, endpoint):
        endpoint.introspection = False
        result = _probe(endpoint)

        assert result["status"] == "graphql_detected"
        assert result["is_graphql"] is True
        assert result["introspection_enabled"] is False
        assert result["schema"] is None
        assert result["finding_check"] is None
        assert "GraphQL introspection is not allowed" in result["evidence"]
        assert _proxy_history.count == 3

    def test_schema_field_without_a_schema_is_not_introspection(self, endpoint):
        """A server that answers the schema query with null has not shown a schema."""
        endpoint.introspection_stub = True
        result = _probe(endpoint)

        assert result["is_graphql"] is True
        assert result["introspection_enabled"] is False
        assert result["finding_check"] is None

    def test_server_that_answers_everything_alike_is_not_graphql(self, endpoint):
        """The trap: the same GraphQL-looking JSON for every request, schema included."""
        endpoint.mode = "static"
        result = _probe(endpoint)

        assert result["status"] == "not_graphql"
        assert result["is_graphql"] is False
        assert result["introspection_enabled"] is None
        assert result["finding_check"] is None
        assert "gives that answer to anything" in result["evidence"]
        assert _proxy_history.count == 2

    @pytest.mark.parametrize("mode", ["html", "echo"])
    def test_plain_200_is_not_graphql(self, endpoint, mode):
        endpoint.mode = mode
        result = _probe(endpoint)

        assert result["status"] == "not_graphql"
        assert result["is_graphql"] is False
        assert result["finding_check"] is None
        assert _proxy_history.count == 1

    def test_schema_too_large_for_the_proxy_is_reported_as_unread(self, endpoint):
        endpoint.types = [
            {"name": f"Type{number}", "kind": "OBJECT", "fields": [{"name": "id"}]}
            for number in range(300)
        ]
        result = _probe(endpoint)

        assert result["introspection_enabled"] is True
        assert result["schema"] is None
        assert "could not be read" in result["evidence"]
        assert result["finding_check"] is not None

    def test_listed_names_are_bounded(self, endpoint):
        endpoint.types = [
            {"name": f"T{number}", "kind": "OBJECT", "fields": [{"name": "id"}]}
            for number in range(60)
        ]
        schema = _probe(endpoint)["schema"]

        assert schema["type_count"] == 60
        assert schema["field_count"] == 60
        assert len(schema["type_names"]) == graphql_tools._MAX_LISTED_NAMES
        assert schema["query_fields"] == []

    def test_malformed_schema_entries_are_skipped(self, endpoint):
        endpoint.types = [
            None,
            "Query",
            {"name": 7, "fields": [{"name": "x"}]},
            {"name": "Query", "kind": "OBJECT", "fields": [{"name": "me"}, {"name": 5}, "x"]},
            {"name": "N" * 500, "kind": "OBJECT", "fields": "not a list"},
        ]
        schema = _probe(endpoint)["schema"]

        assert schema["type_count"] == 2
        assert schema["field_count"] == 3
        assert schema["query_fields"] == ["me"]
        assert schema["type_names"] == ["Query", "N" * graphql_tools._MAX_NAME_CHARS]

    def test_unreachable_endpoint_is_inconclusive(self, endpoint):
        endpoint.stop()
        result = _probe(endpoint)

        assert result["status"] == "inconclusive"
        assert result["is_graphql"] is False
        assert "failed" in result["evidence"]

    @pytest.mark.parametrize("url", ["not a url", "ftp://127.0.0.1/graphql", ""])
    def test_malformed_url_sends_nothing(self, url):
        result = graphql_probe.invoke({"url": url})

        assert result["status"] == "error"
        assert result["is_graphql"] is False
        assert _proxy_history.count == 0


class TestGraphQLLimits:
    def test_permissive_server_accepts_all_three(self, endpoint):
        result = _limits(endpoint)

        assert result["status"] == "observed"
        assert result["batching"]["accepted"] is True
        assert result["aliases"]["accepted"] is True
        assert result["aliases"]["alias_count"] == 5
        assert result["depth"]["accepted"] is True
        assert result["depth"]["depth"] == 10
        assert _proxy_history.count == 6

    def test_deep_query_really_is_ten_levels_deep(self):
        query = graphql_tools._deep_type_query(10)
        assert _brace_depth(query) == 10
        assert query.count("{") == query.count("}")

    def test_strict_server_refuses_all_three(self, endpoint):
        endpoint.batching = "refuse"
        endpoint.max_aliases = 3
        endpoint.max_depth = 5
        result = _limits(endpoint)

        assert result["status"] == "observed"
        assert result["batching"]["accepted"] is False
        assert "Batched queries are not supported" in result["batching"]["evidence"]
        assert result["aliases"]["accepted"] is False
        assert "Too many aliases: 5" in result["aliases"]["evidence"]
        assert result["depth"]["accepted"] is False
        assert "Query depth 10 exceeds the maximum of 5" in result["depth"]["evidence"]

    def test_depth_limit_just_above_the_query_accepts_it(self, endpoint):
        endpoint.max_depth = 10
        assert _limits(endpoint)["depth"]["accepted"] is True

        endpoint.max_depth = 9
        assert _limits(endpoint)["depth"]["accepted"] is False

    def test_depth_is_not_tested_when_introspection_is_refused(self, endpoint):
        """A refused deep query would only repeat that introspection is off."""
        endpoint.introspection = False
        result = _limits(endpoint)

        assert result["depth"]["accepted"] is None
        assert result["depth"]["evidence"].startswith("not tested")
        assert result["batching"]["accepted"] is True
        # The deep query is not sent after the shallow one is refused.
        assert _proxy_history.count == 5

    def test_batch_answered_with_one_result_is_not_batching(self, endpoint):
        """A server that takes the array but runs only its first operation."""
        endpoint.batching = "first_only"
        result = _limits(endpoint)

        assert result["batching"]["accepted"] is False
        assert result["aliases"]["accepted"] is True

    def test_server_that_answers_everything_alike_is_not_tested(self, endpoint):
        """The trap: a 200 for every request must not read as accepted batching."""
        endpoint.mode = "static"
        result = _limits(endpoint)

        assert result["status"] == "not_graphql"
        assert result["batching"] is None
        assert result["aliases"] is None
        assert result["depth"] is None
        assert _proxy_history.count == 2

    def test_observations_are_not_called_vulnerabilities(self, endpoint):
        result = _limits(endpoint)
        assert "vulnerable" not in result
        assert "finding_check" not in result

    def test_unreachable_endpoint_is_inconclusive(self, endpoint):
        endpoint.stop()
        result = _limits(endpoint)

        assert result["status"] == "inconclusive"
        assert result["batching"] is None

    def test_malformed_url_sends_nothing(self):
        result = graphql_test_limits.invoke({"url": "not a url"})

        assert result["status"] == "error"
        assert _proxy_history.count == 0
