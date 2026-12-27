"""GraphQL tools for API testing: find an endpoint, read its schema, observe its limits.

Every request is a small POST sent through the proxy. A result reports what
the responses showed; nothing is called a weakness on a status code alone.
"""

from __future__ import annotations

import json
from typing import Any

from clearwing.agent.tooling import tool
from clearwing.agent.tools.recon.finding_check_tools import send_through_proxy, stored_body
from clearwing.findings.live_checks import (
    CheckError,
    HttpRequestSpec,
    ObservedResponse,
    describe_response,
    is_rate_limit_or_server_error,
)

_TYPENAME_QUERY = "{__typename}"

# Sent to tell a GraphQL server from one that answers every request the same
# way. It is valid JSON with no "query" key, so a GraphQL server cannot answer
# it with data.
_NOT_GRAPHQL_BODY = {"clearwing_probe": "not a graphql request"}

# Asks for the kind of the root query type. Every GraphQL schema answers
# "OBJECT", a word that is not in the query, so a server that only echoes its
# input cannot produce it.
_INTROSPECTION_QUERY = "{__schema{queryType{name kind}}}"

_SCHEMA_LISTING_QUERY = "{__schema{types{name kind fields{name}}}}"

# How many type and field names a result carries, and how long one may be.
# The schema comes from the target, so nothing about its size is trusted.
_MAX_LISTED_NAMES = 50
_MAX_NAME_CHARS = 100

_MAX_ERROR_MESSAGE_CHARS = 200

_ALIAS_COUNT = 5

# The nested query asks for the fields of the built-in __Type type and then
# follows "ofType" links, which end in null after a step or two. That makes it
# deep but cheap: the response stays a few hundred bytes on any server.
_DEEP_QUERY_DEPTH = 10
_SHALLOW_TYPE_QUERY = '{__type(name:"__Type"){name}}'


def _deep_type_query(depth: int) -> str:
    """A query nested ``depth`` selection sets deep, built from introspection fields."""
    # __type, fields, type and the innermost name take four levels.
    of_type_links = depth - 4
    query = '{__type(name:"__Type"){fields{type{'
    query += "ofType{" * of_type_links
    query += "name"
    query += "}" * of_type_links
    query += "}}}}"
    return query


def _post_json(url: str, payload: Any) -> ObservedResponse:
    """POST a JSON payload to the endpoint through the proxy."""
    return send_through_proxy(
        HttpRequestSpec(
            method="POST",
            url=url,
            headers={"Content-Type": "application/json"},
            body=json.dumps(payload, separators=(",", ":")),
        )
    )


def _json_or_none(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _parsed_json(response: ObservedResponse) -> Any:
    """The response body as JSON, or None if it is not JSON (or was cut off)."""
    return _json_or_none(response.body)


def _data_of(parsed: Any) -> dict[str, Any]:
    """The "data" object of a GraphQL response, or {} if there is none."""
    if not isinstance(parsed, dict):
        return {}
    data = parsed.get("data")
    return data if isinstance(data, dict) else {}


def _first_error_message(parsed: Any) -> str:
    """The first GraphQL error message of a response, shortened, or ""."""
    if not isinstance(parsed, dict):
        return ""
    errors = parsed.get("errors")
    if not isinstance(errors, list) or not errors:
        return ""
    first = errors[0]
    message = first.get("message") if isinstance(first, dict) else first
    return str(message)[:_MAX_ERROR_MESSAGE_CHARS]


def _has_typename(parsed: Any) -> bool:
    typename = _data_of(parsed).get("__typename")
    return isinstance(typename, str) and bool(typename)


def _observation(what: str, response: ObservedResponse) -> dict[str, Any]:
    return {"request": what, **describe_response(response)}


def _no_answer_text(response: ObservedResponse) -> str:
    """Say why a response is not an answer to the query, or return "" if it is one.

    A dropped connection, a rate limit and a server error say nothing about
    what the endpoint allows, so the caller reports "not known" for them.
    """
    if response.error:
        return f"the request failed: {response.error}"
    if is_rate_limit_or_server_error(response.status_code):
        return (
            f"status {response.status_code} is a rate limit or a server error, "
            "not an answer to the query"
        )
    return ""


def _refusal_text(response: ObservedResponse, parsed: Any) -> str:
    """Describe a response that did not carry the expected data."""
    if response.error:
        return f"the request failed: {response.error}"
    message = _first_error_message(parsed)
    if message:
        return f"status {response.status_code} with the error {message!r}"
    return f"status {response.status_code} without the expected data"


def _detect_graphql(url: str, observations: list[dict[str, Any]]) -> tuple[str, str]:
    """Decide whether the URL is a GraphQL endpoint. Appends what was seen.

    Returns a status and the evidence for it. The status is "graphql" when
    ``{__typename}`` is answered with a type name and a request that is not
    GraphQL is not; "not_graphql" otherwise; "inconclusive" when a request
    got no answer.
    """
    typename_response = _post_json(url, {"query": _TYPENAME_QUERY})
    observations.append(_observation("typename_query", typename_response))
    if typename_response.error:
        return "inconclusive", f"the request failed: {typename_response.error}"
    if not _has_typename(_parsed_json(typename_response)):
        return (
            "not_graphql",
            f"the {_TYPENAME_QUERY} query got status {typename_response.status_code} "
            "and no data.__typename in the response",
        )

    control_response = _post_json(url, _NOT_GRAPHQL_BODY)
    observations.append(_observation("not_graphql_control", control_response))
    if control_response.error:
        return "inconclusive", f"the control request failed: {control_response.error}"
    if _has_typename(_parsed_json(control_response)):
        return (
            "not_graphql",
            "a request that is not GraphQL was answered with data.__typename too, so the "
            "server gives that answer to anything and the query did not produce it",
        )

    typename = _data_of(_parsed_json(typename_response))["__typename"]
    return (
        "graphql",
        f"the {_TYPENAME_QUERY} query returned data.__typename "
        f"{typename[:_MAX_NAME_CHARS]!r} and a request that is not GraphQL did not",
    )


def _root_query_type_name(parsed: Any) -> str | None:
    """The name of the root query type in an introspection answer, or None.

    The answer must describe a real schema: a named root query type of kind
    OBJECT. A null schema, or an error with no data, returns None.
    """
    schema = _data_of(parsed).get("__schema")
    if not isinstance(schema, dict):
        return None
    query_type = schema.get("queryType")
    if not isinstance(query_type, dict) or query_type.get("kind") != "OBJECT":
        return None
    name = query_type.get("name")
    if not isinstance(name, str) or not name:
        return None
    return name[:_MAX_NAME_CHARS]


def _bounded_names(items: Any) -> list[str]:
    """Up to the listing limit of text "name" values from a list of objects."""
    names: list[str] = []
    if not isinstance(items, list):
        return names
    for item in items:
        if len(names) >= _MAX_LISTED_NAMES:
            break
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            names.append(item["name"][:_MAX_NAME_CHARS])
    return names


def _summarize_schema(types: list[Any], query_type_name: str) -> dict[str, Any]:
    """Count the schema's own types and fields and list a bounded number of names.

    Types whose name starts with "__" are the introspection system's and are
    left out, as the GraphQL specification reserves that prefix for it.
    """
    own_types = [
        entry
        for entry in types
        if isinstance(entry, dict)
        and isinstance(entry.get("name"), str)
        and not entry["name"].startswith("__")
    ]
    field_count = 0
    query_fields: list[str] = []
    for entry in own_types:
        fields = entry.get("fields")
        if not isinstance(fields, list):
            continue
        field_count += len(fields)
        if entry["name"] == query_type_name:
            query_fields = _bounded_names(fields)
    return {
        "type_count": len(own_types),
        "field_count": field_count,
        "type_names": _bounded_names(own_types),
        "query_fields": query_fields,
        "names_limited_to": _MAX_LISTED_NAMES,
    }


def _introspection_finding_check(url: str, status_code: int) -> dict[str, Any]:
    """Arguments for record_http_finding that replay the introspection query.

    The control is the ``{__typename}`` query: a valid GraphQL request whose
    answer does not contain the expected word.
    """
    return {
        "description": f"GraphQL introspection is enabled at {url}: the schema can be read",
        "severity": "low",
        "method": "POST",
        "url": url,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps({"query": _INTROSPECTION_QUERY}, separators=(",", ":")),
        "expect_status": status_code,
        "expect_substring": "OBJECT",
        "control_url": url,
        "control_headers": {"Content-Type": "application/json"},
        "control_body": json.dumps({"query": _TYPENAME_QUERY}, separators=(",", ":")),
    }


def _probe_result(
    status: str,
    evidence: str,
    observations: list[dict[str, Any]],
    introspection_enabled: bool | None = None,
    schema: dict[str, Any] | None = None,
    check: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "status": status,
        "is_graphql": status == "graphql_detected",
        "introspection_enabled": introspection_enabled,
        "schema": schema,
        "evidence": evidence,
        "observations": observations,
        "finding_check": check,
    }


@tool
def graphql_probe(url: str) -> dict:
    """Check whether a URL is a GraphQL endpoint and whether introspection is enabled.

    Sends at most four small POST requests through the proxy:

    1. ``{__typename}``, which must return data.__typename;
    2. a JSON body that is not GraphQL, which must not, or the server answers
       everything the same way and is not reported as GraphQL;
    3. an introspection query for the root query type;
    4. if that worked, a listing of type and field names.

    When introspection is enabled, ``finding_check`` holds the arguments for
    ``record_http_finding``. Pass them unchanged to record it, then call
    ``replay_finding`` to reproduce it.

    Only endpoints that take a JSON POST are tested. The proxy keeps the
    first 10000 characters of a response, so the listing of a larger schema is
    cut off; ``schema`` is then null and the evidence says so. Use
    ``proxy_request`` with a narrower ``__type(name: ...)`` query to read it
    in pieces.

    Args:
        url: Full http(s) URL of the suspected GraphQL endpoint.

    Returns:
        Dict with keys status, is_graphql, introspection_enabled, schema,
        evidence, observations and finding_check. status is "graphql_detected",
        "not_graphql", "inconclusive" (a request got no answer) or "error"
        (the URL is malformed, nothing was sent). introspection_enabled is
        null when it was not tested or the query got no answer (a failed
        request, a 429 or a 5xx). schema has type_count, field_count,
        type_names and query_fields, with at most 50 names each.
    """
    try:
        url = HttpRequestSpec.from_dict({"method": "POST", "url": url}, what="request").url
    except CheckError as error:
        return _probe_result("error", str(error), [])

    observations: list[dict[str, Any]] = []
    detected, detection_evidence = _detect_graphql(url, observations)
    if detected != "graphql":
        return _probe_result(detected, detection_evidence, observations)

    introspection_response = _post_json(url, {"query": _INTROSPECTION_QUERY})
    observations.append(_observation("introspection_query", introspection_response))
    introspection = _parsed_json(introspection_response)
    query_type_name = _root_query_type_name(introspection)
    no_answer = _no_answer_text(introspection_response)
    if query_type_name is None and no_answer:
        return _probe_result(
            "graphql_detected",
            f"{detection_evidence}. Introspection could not be tested: {no_answer}",
            observations,
        )
    if query_type_name is None:
        refusal = _refusal_text(introspection_response, introspection)
        return _probe_result(
            "graphql_detected",
            f"{detection_evidence}. Introspection is not available: {refusal}",
            observations,
            introspection_enabled=False,
        )

    evidence = (
        f"{detection_evidence}. Introspection is enabled: the schema query returned "
        f"the root query type {query_type_name!r} of kind OBJECT"
    )
    check = _introspection_finding_check(url, introspection_response.status_code)

    listing_response = _post_json(url, {"query": _SCHEMA_LISTING_QUERY})
    observations.append(_observation("schema_listing_query", listing_response))
    # The history keeps twice as much of a body as proxy_request returns.
    listing_body, listing_is_whole = stored_body(listing_response)
    listing_json = _json_or_none(listing_body)
    listing = _data_of(listing_json).get("__schema")
    types = listing.get("types") if isinstance(listing, dict) else None
    if not isinstance(types, list):
        if listing_json is not None or listing_response.error:
            evidence += ". The listing of types was not returned: " + _refusal_text(
                listing_response, listing_json
            )
        elif not listing_is_whole:
            evidence += (
                ". The listing of types is too large to summarize: it is longer than the "
                f"{len(listing_body)} characters of a response the proxy keeps"
            )
        else:
            evidence += (
                f". The listing of types was not returned: status "
                f"{listing_response.status_code} with a body that is not JSON"
            )
        return _probe_result(
            "graphql_detected", evidence, observations, introspection_enabled=True, check=check
        )

    schema = _summarize_schema(types, query_type_name)
    evidence += (
        f". The schema lists {schema['type_count']} types of its own "
        f"with {schema['field_count']} fields"
    )
    return _probe_result(
        "graphql_detected",
        evidence,
        observations,
        introspection_enabled=True,
        schema=schema,
        check=check,
    )


def _batching_observation(url: str, observations: list[dict[str, Any]]) -> dict[str, Any]:
    """Send two operations in one JSON array and see whether both are answered."""
    response = _post_json(url, [{"query": _TYPENAME_QUERY}, {"query": _TYPENAME_QUERY}])
    observations.append(_observation("batch_of_two_queries", response))
    parsed = _parsed_json(response)
    if isinstance(parsed, list) and len(parsed) == 2 and all(_has_typename(p) for p in parsed):
        return {
            "accepted": True,
            "evidence": "an array of two queries was answered with an array of two results",
        }
    no_answer = _no_answer_text(response)
    if no_answer:
        return {"accepted": None, "evidence": f"not known: {no_answer}"}
    return {
        "accepted": False,
        "evidence": "an array of two queries was not answered with two results: "
        + _refusal_text(response, parsed),
    }


def _alias_observation(url: str, observations: list[dict[str, Any]]) -> dict[str, Any]:
    """Ask for the same field under several aliases and see whether all come back."""
    aliases = [f"a{number}" for number in range(1, _ALIAS_COUNT + 1)]
    query = "{" + " ".join(f"{alias}:__typename" for alias in aliases) + "}"
    response = _post_json(url, {"query": query})
    observations.append(_observation("aliased_query", response))
    parsed = _parsed_json(response)
    data = _data_of(parsed)
    if all(isinstance(data.get(alias), str) for alias in aliases):
        return {
            "accepted": True,
            "alias_count": _ALIAS_COUNT,
            "evidence": f"one query with {_ALIAS_COUNT} aliases of the same field "
            f"returned all {_ALIAS_COUNT} values",
        }
    no_answer = _no_answer_text(response)
    if no_answer:
        return {
            "accepted": None,
            "alias_count": _ALIAS_COUNT,
            "evidence": f"not known: {no_answer}",
        }
    return {
        "accepted": False,
        "alias_count": _ALIAS_COUNT,
        "evidence": f"a query with {_ALIAS_COUNT} aliases did not return all values: "
        + _refusal_text(response, parsed),
    }


def _depth_observation(url: str, observations: list[dict[str, Any]]) -> dict[str, Any]:
    """Send a shallow and a deep query on the same field and compare the answers.

    The shallow query is the control. If it is refused, the server refuses
    introspection fields as such, and a refused deep query would say nothing
    about a depth limit.
    """
    result: dict[str, Any] = {"depth": _DEEP_QUERY_DEPTH}

    shallow_response = _post_json(url, {"query": _SHALLOW_TYPE_QUERY})
    observations.append(_observation("shallow_type_query", shallow_response))
    shallow = _parsed_json(shallow_response)
    shallow_type = _data_of(shallow).get("__type")
    if not isinstance(shallow_type, dict) or shallow_type.get("name") != "__Type":
        result["accepted"] = None
        result["evidence"] = (
            "not tested: the nested query is built from introspection fields and the server "
            "did not answer a shallow one: " + _refusal_text(shallow_response, shallow)
        )
        return result

    deep_response = _post_json(url, {"query": _deep_type_query(_DEEP_QUERY_DEPTH)})
    observations.append(_observation("deep_type_query", deep_response))
    deep = _parsed_json(deep_response)
    deep_type = _data_of(deep).get("__type")
    if isinstance(deep_type, dict) and isinstance(deep_type.get("fields"), list):
        result["accepted"] = True
        result["evidence"] = (
            f"a query nested {_DEEP_QUERY_DEPTH} levels deep was answered with data; "
            "any depth limit is above that"
        )
    elif _no_answer_text(deep_response):
        result["accepted"] = None
        result["evidence"] = f"not known: {_no_answer_text(deep_response)}"
    else:
        result["accepted"] = False
        result["evidence"] = (
            f"a query nested {_DEEP_QUERY_DEPTH} levels deep was refused while a shallow "
            "query on the same field was answered: " + _refusal_text(deep_response, deep)
        )
    return result


@tool
def graphql_test_limits(url: str) -> dict:
    """Observe whether a GraphQL endpoint accepts batching, aliases and a nested query.

    Sends at most six small POST requests through the proxy: the two that
    confirm the endpoint is GraphQL, one array of two ``{__typename}`` queries,
    one query with 5 aliases of ``__typename``, and a shallow and a 10-level
    query built from introspection fields whose answer is a few hundred bytes.
    This is a look at the configuration, not a load test: the sizes are fixed
    and nothing is repeated.

    The results are observations. Accepted batching and aliases make brute
    force and resource exhaustion cheaper for an attacker, but nothing here
    shows that the server can be exhausted, so no finding check is returned.
    If an observation matters for the engagement, record it with
    ``record_finding`` and it will be reported at the level "suspicion".

    Args:
        url: Full http(s) URL of the GraphQL endpoint.

    Returns:
        Dict with keys status, batching, aliases, depth, evidence and
        observations. status is "observed", "not_graphql", "inconclusive" or
        "error". batching, aliases and depth each carry "accepted" (true,
        false, or null when it could not be tested) and their own evidence;
        they are null when status is not "observed".
    """
    try:
        url = HttpRequestSpec.from_dict({"method": "POST", "url": url}, what="request").url
    except CheckError as error:
        return _limits_result("error", str(error), [])

    observations: list[dict[str, Any]] = []
    detected, detection_evidence = _detect_graphql(url, observations)
    if detected != "graphql":
        return _limits_result(detected, detection_evidence, observations)

    batching = _batching_observation(url, observations)
    aliases = _alias_observation(url, observations)
    depth = _depth_observation(url, observations)
    evidence = (
        f"batching: {batching['evidence']}; aliases: {aliases['evidence']}; "
        f"depth: {depth['evidence']}"
    )
    return _limits_result("observed", evidence, observations, batching, aliases, depth)


def _limits_result(
    status: str,
    evidence: str,
    observations: list[dict[str, Any]],
    batching: dict[str, Any] | None = None,
    aliases: dict[str, Any] | None = None,
    depth: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "status": status,
        "batching": batching,
        "aliases": aliases,
        "depth": depth,
        "evidence": evidence,
        "observations": observations,
    }


def get_graphql_tools() -> list[Any]:
    """Return the GraphQL tools for API testing."""
    return [graphql_probe, graphql_test_limits]
