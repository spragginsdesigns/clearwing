"""JWT tools for API testing: inspect a token, test signature checks, try weak HMAC secrets.

Every result says what was seen. A tool reports a weakness only when the
responses (or a recomputed signature) show it, and anything it cannot test
comes back with a status that says so.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import string
import time
from dataclasses import dataclass
from typing import Any

from clearwing.agent.tooling import tool
from clearwing.agent.tools.recon.finding_check_tools import _send_through_proxy
from clearwing.findings.live_checks import CheckError, HttpRequestSpec, ObservedResponse

# A token arrives from the target or from the model, so its size is capped
# before anything is decoded.
_MAX_TOKEN_CHARS = 8192

_BASE64URL_CHARS = frozenset(string.ascii_letters + string.digits + "-_")

_HMAC_DIGESTS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}

# Header parameters that tell a verifier where to find the key. Each one is a
# place to look for key-injection issues, so their presence is reported.
_KEY_REFERENCE_HEADERS = ("kid", "jku", "x5u", "jwk", "x5c")

# Secrets that show up in tutorials, framework defaults and sample configs.
# The list is short on purpose: this is a check for a careless secret, not a
# cracking run. Longer lists belong in hashcat inside the Kali container.
_COMMON_SECRETS = (
    "",
    "secret",
    "secretkey",
    "secret_key",
    "secret-key",
    "your-256-bit-secret",
    "your_jwt_secret",
    "jwt_secret",
    "jwtsecret",
    "jwt-secret",
    "jwt",
    "token",
    "password",
    "passw0rd",
    "pass",
    "changeme",
    "change_me",
    "changeit",
    "admin",
    "root",
    "test",
    "testing",
    "dev",
    "development",
    "default",
    "key",
    "private",
    "supersecret",
    "super-secret",
    "mysecret",
    "my-secret",
    "s3cr3t",
    "123456",
    "12345678",
    "qwerty",
    "letmein",
    "hello",
    "example",
    "shhhhh",
    "keyboard cat",
)

# Limits on a caller's wordlist, so one call cannot run for an unbounded time.
_MAX_WORDLIST_ENTRIES = 10_000
_MAX_SECRET_CHARS = 256

# The claim added to a token to change its payload. A new claim is used
# instead of editing an existing one: an endpoint that skips the signature
# check then answers exactly as it does for the original token, which is what
# the comparison needs. Editing "sub" would change the answer either way.
_PROBE_CLAIM = "clearwing_probe"

# How much of a response body is shown per request, and how much of the
# original body is offered as the text a recorded check should look for.
_BODY_EXCERPT_CHARS = 200
_CHECK_TEXT_CHARS = 120


class JwtFormatError(ValueError):
    """The text is not a three-part JWT with a JSON header and JSON claims."""


@dataclass(frozen=True)
class ParsedJwt:
    """A JWT split into its parts. Nothing about it has been verified."""

    header: dict[str, Any]
    claims: dict[str, Any]
    header_b64: str
    payload_b64: str
    signature_b64: str

    @property
    def algorithm(self) -> str:
        """The "alg" header as text, or "" if it is missing or not text."""
        alg = self.header.get("alg")
        return alg if isinstance(alg, str) else ""

    @property
    def signing_input(self) -> bytes:
        """The bytes the signature is computed over: header and payload as sent."""
        return f"{self.header_b64}.{self.payload_b64}".encode("ascii")


def _base64url_decode(text: str) -> bytes:
    """Decode unpadded base64url, refusing characters outside its alphabet.

    The standard library skips unknown characters by default, which would let
    a damaged token decode to something that looks valid.
    """
    if not text or any(char not in _BASE64URL_CHARS for char in text):
        raise ValueError("not base64url")
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _base64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _decode_json_object(part_b64: str, what: str) -> dict[str, Any]:
    """Decode one token part that must be a JSON object. ``what`` names it in errors."""
    try:
        decoded = json.loads(_base64url_decode(part_b64))
    except (ValueError, RecursionError) as error:
        raise JwtFormatError(f"the {what} is not base64url-encoded JSON") from error
    if not isinstance(decoded, dict):
        raise JwtFormatError(f"the {what} is JSON but not an object")
    return decoded


def parse_jwt(token: str) -> ParsedJwt:
    """Split a compact JWT and decode its header and claims without verifying it.

    Raises JwtFormatError if the text is not a JWT.
    """
    if not isinstance(token, str):
        raise JwtFormatError("the token must be text")
    token = token.strip()
    if not token:
        raise JwtFormatError("the token is empty")
    if len(token) > _MAX_TOKEN_CHARS:
        raise JwtFormatError(f"the token is longer than {_MAX_TOKEN_CHARS} characters")

    parts = token.split(".")
    if len(parts) == 5:
        raise JwtFormatError(
            "the token has five parts, so it is an encrypted JWE, not a signed JWT; "
            "use parse_vault_blob for it"
        )
    if len(parts) != 3:
        raise JwtFormatError(f"a JWT has three dot-separated parts, this has {len(parts)}")

    header_b64, payload_b64, signature_b64 = parts
    header = _decode_json_object(header_b64, "header")
    claims = _decode_json_object(payload_b64, "payload")
    # An unsigned token has an empty third part; anything else must decode.
    if signature_b64:
        try:
            _base64url_decode(signature_b64)
        except ValueError as error:
            raise JwtFormatError("the signature is not base64url") from error

    return ParsedJwt(
        header=header,
        claims=claims,
        header_b64=header_b64,
        payload_b64=payload_b64,
        signature_b64=signature_b64,
    )


def _time_claim_status(name: str, value: Any, now: float) -> str:
    """Say where a time claim stands against the clock.

    exp: "expired" or "valid". nbf: "not_yet_valid" or "active".
    iat: "in_the_future" or "in_the_past". Any of them: "not_a_number".
    """
    # bool is a subclass of int, and True would otherwise read as second 1.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "not_a_number"
    if name == "exp":
        return "expired" if value <= now else "valid"
    if name == "nbf":
        return "not_yet_valid" if value > now else "active"
    return "in_the_future" if value > now else "in_the_past"


def inspect_parsed_jwt(parsed: ParsedJwt, now: float) -> dict[str, Any]:
    """Describe a parsed token: algorithm, key references, time claims, problems.

    ``now`` is passed in so the time checks can be tested against a fixed clock.
    """
    algorithm = parsed.algorithm
    problems: list[str] = []

    if not algorithm:
        problems.append('the header has no "alg", or it is not text')
    elif algorithm.lower() == "none":
        problems.append('the header says alg "none": the token is unsigned')
    if algorithm and algorithm.lower() != "none" and not parsed.signature_b64:
        problems.append(f"the header says alg {algorithm!r} but the signature is empty")
    if algorithm.lower() == "none" and parsed.signature_b64:
        problems.append('the header says alg "none" but a signature is present')

    key_references = [name for name in _KEY_REFERENCE_HEADERS if name in parsed.header]

    time_claims: dict[str, dict[str, Any]] = {}
    for name in ("exp", "nbf", "iat"):
        if name not in parsed.claims:
            time_claims[name] = {"present": False}
            continue
        value = parsed.claims[name]
        time_claims[name] = {
            "present": True,
            "value": value,
            "status": _time_claim_status(name, value, now),
        }

    if not time_claims["exp"]["present"]:
        problems.append('there is no "exp" claim, so the token never expires on its own')
    for name, claim in time_claims.items():
        status = claim.get("status")
        if status == "not_a_number":
            problems.append(f'the "{name}" claim is not a number')
        elif status in ("expired", "not_yet_valid", "in_the_future"):
            problems.append(f'the "{name}" claim is {status.replace("_", " ")}')

    summary = f"decoded without verifying: alg {algorithm or 'missing'}"
    if key_references:
        summary += f", key reference headers {', '.join(key_references)}"
    summary += f", {len(parsed.claims)} claims, {len(problems)} problems noted"

    return {
        "status": "decoded",
        "algorithm": algorithm,
        "header": parsed.header,
        "claims": parsed.claims,
        "signature_present": bool(parsed.signature_b64),
        "key_reference_headers": key_references,
        "time_claims": time_claims,
        "problems": problems,
        "evidence": summary,
    }


@tool
def jwt_inspect(token: str) -> dict:
    """Decode a JWT's header and claims without verifying it. Sends nothing.

    Use this first on any JWT found in a response, a cookie or the proxy
    history. It reports the algorithm, which key reference headers are present
    (kid, jku, x5u, jwk, x5c), where exp, nbf and iat stand against the clock,
    and structural problems such as alg "none" or a missing signature.

    Nothing here says whether the server checks the signature. Use
    ``jwt_test_signature_checks`` for that.

    Args:
        token: The JWT in compact form (header.payload.signature).

    Returns:
        Dict with status "decoded" and keys algorithm, header, claims,
        signature_present, key_reference_headers, time_claims, problems and
        evidence; or status "error" with the reason under evidence.
    """
    try:
        parsed = parse_jwt(token)
    except JwtFormatError as error:
        return {"status": "error", "evidence": f"not a JWT: {error}"}
    return inspect_parsed_jwt(parsed, now=time.time())


def _token_with_probe_claim(parsed: ParsedJwt) -> str:
    """The token with one claim added and the original signature kept.

    A server that checks the signature must refuse it, because the signature
    no longer matches the payload.
    """
    claims = {**parsed.claims, _PROBE_CLAIM: "1"}
    payload_b64 = _base64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    return f"{parsed.header_b64}.{payload_b64}.{parsed.signature_b64}"


def _token_with_alg_none(parsed: ParsedJwt) -> str:
    """The token with its header changed to alg "none" and the signature removed."""
    header = {**parsed.header, "alg": "none"}
    header_b64 = _base64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    return f"{header_b64}.{parsed.payload_b64}."


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _observation(
    variant: str, response: ObservedResponse, original: ObservedResponse | None
) -> dict[str, Any]:
    """What one request showed, and how it compares with the original token's response.

    ``outcome`` is "accepted" when status and body equal the original's,
    "rejected" when the status differs, and "unclear" when the status is the
    same but the body is not. The body must match as well because some servers
    answer a bad token with the success status and an error message.
    """
    seen: dict[str, Any] = {
        "variant": variant,
        "status_code": response.status_code,
        "body_excerpt": response.body[:_BODY_EXCERPT_CHARS],
        "proxy_request_id": response.request_id,
        "error": response.error,
    }
    if original is None:
        return seen
    if response.error:
        seen["outcome"] = "failed"
    elif response.status_code != original.status_code:
        seen["outcome"] = "rejected"
    elif response.body == original.body:
        seen["outcome"] = "accepted"
    else:
        seen["outcome"] = "unclear"
    return seen


def _signature_finding_check(
    request: HttpRequestSpec,
    forged_token: str,
    how_forged: str,
    original: ObservedResponse,
    without_token: ObservedResponse,
) -> dict[str, Any]:
    """Arguments for record_http_finding that replay the accepted forged token.

    The control is the same request without a token, which the endpoint was
    seen to answer with a different status.
    """
    check: dict[str, Any] = {
        "description": (
            f"JWT signature is not verified at {request.url}: a token with {how_forged} "
            "is accepted like the original token"
        ),
        "severity": "high",
        "method": request.method,
        "url": request.url,
        "headers": _bearer(forged_token),
        "control_url": request.url,
        "control_headers": {},
        "expect_status": original.status_code,
    }
    # The start of the protected response makes the check stricter than the
    # status alone, as long as the response without a token does not show it.
    text = original.body[:_CHECK_TEXT_CHARS]
    if text and text not in without_token.body:
        check["expect_substring"] = text
    return check


def _signature_result(
    status: str, evidence: str, observations: list[dict[str, Any]], check: dict[str, Any] | None
) -> dict[str, Any]:
    return {
        "status": status,
        "vulnerable": status == "signature_not_verified",
        "evidence": evidence,
        "observations": observations,
        "finding_check": check,
    }


@tool
def jwt_test_signature_checks(url: str, token: str, method: str = "GET") -> dict:
    """Test whether an endpoint checks the signature of a JWT sent as a Bearer token.

    Sends at most four requests through the proxy, all to ``url``:

    1. the original token, which must get a 2xx response;
    2. no token, which must get a different status, or the endpoint is not
       protected and nothing about the JWT can be concluded;
    3. the token with one claim added and the original signature;
    4. the token with alg "none" and no signature.

    Requests 3 and 4 are only sent if 1 and 2 came out as required. A forged
    token counts as accepted only if its response has the same status and the
    same body as the original token's.

    When a forged token is accepted, ``finding_check`` holds the arguments for
    ``record_http_finding``. Pass them unchanged to record the finding, then
    call ``replay_finding`` to reproduce it.

    Args:
        url: Full http(s) URL of an endpoint that accepts the token.
        token: A JWT the endpoint currently accepts.
        method: HTTP method to use (default: GET).

    Returns:
        Dict with keys status, vulnerable, evidence, observations and
        finding_check. status is one of:
        "signature_not_verified" - a forged token was accepted (vulnerable is true);
        "forgeries_rejected" - both forged tokens got a different status;
        "endpoint_not_protected" - the endpoint answers the same without a token;
        "token_not_accepted" - the original token did not get a 2xx response;
        "inconclusive" - the responses do not allow a conclusion;
        "error" - the token or the URL is malformed, nothing was sent.
        Only the first 5000 characters of a response body are compared.
    """
    try:
        parsed = parse_jwt(token)
    except JwtFormatError as error:
        return _signature_result("error", f"not a JWT: {error}", [], None)
    try:
        request = HttpRequestSpec.from_dict({"method": method, "url": url}, what="request")
    except CheckError as error:
        return _signature_result("error", str(error), [], None)

    def send(headers: dict[str, str]) -> ObservedResponse:
        return _send_through_proxy(
            HttpRequestSpec(method=request.method, url=request.url, headers=headers)
        )

    original = send(_bearer(token.strip()))
    observations = [_observation("original_token", original, None)]
    if original.error:
        return _signature_result(
            "inconclusive",
            f"the request with the original token failed: {original.error}",
            observations,
            None,
        )
    if not 200 <= original.status_code <= 299:
        return _signature_result(
            "token_not_accepted",
            f"the original token got status {original.status_code}, not a 2xx response, "
            "so there is no accepted response to compare forged tokens with",
            observations,
            None,
        )

    without_token = send({})
    observations.append(_observation("no_token", without_token, original))
    if without_token.error:
        return _signature_result(
            "inconclusive",
            f"the request without a token failed: {without_token.error}",
            observations,
            None,
        )
    if without_token.status_code == original.status_code:
        if without_token.body == original.body:
            return _signature_result(
                "endpoint_not_protected",
                f"the endpoint answers status {original.status_code} with the same body with "
                "and without the token, so it does not require the token and nothing about "
                "the JWT can be concluded",
                observations,
                None,
            )
        return _signature_result(
            "inconclusive",
            f"the endpoint answers status {original.status_code} with and without the token "
            "but with different bodies, so the status cannot tell an accepted token from a "
            "refused one; compare the bodies by hand",
            observations,
            None,
        )

    forged_tokens = [
        ("altered_claim", "an added claim and the original signature", _token_with_probe_claim),
        ("alg_none", 'alg "none" and no signature', _token_with_alg_none),
    ]
    check = None
    accepted: list[str] = []
    for variant, how_forged, build in forged_tokens:
        forged_token = build(parsed)
        response = send(_bearer(forged_token))
        seen = _observation(variant, response, original)
        observations.append(seen)
        if seen["outcome"] != "accepted":
            continue
        accepted.append(how_forged)
        if check is None:
            check = _signature_finding_check(
                request, forged_token, how_forged, original, without_token
            )

    outcomes = [seen["outcome"] for seen in observations[2:]]
    summary = (
        f"original token: status {original.status_code}; no token: status "
        f"{without_token.status_code}; altered claim: {outcomes[0]} "
        f"(status {observations[2]['status_code']}); alg none: {outcomes[1]} "
        f"(status {observations[3]['status_code']})"
    )
    if accepted:
        return _signature_result(
            "signature_not_verified",
            f"a token with {' and a token with '.join(accepted)} got the same status and body "
            f"as the original token. {summary}",
            observations,
            check,
        )
    if all(outcome == "rejected" for outcome in outcomes):
        return _signature_result(
            "forgeries_rejected",
            f"both forged tokens got a different status than the original token. {summary}. "
            "This does not show that the key is strong or that other algorithms are refused",
            observations,
            None,
        )
    return _signature_result(
        "inconclusive",
        "no forged token got the original token's exact response, but not every one was "
        f"refused with a different status. {summary}",
        observations,
        None,
    )


def _candidate_secrets(wordlist: list[str] | None) -> list[str]:
    """The built-in secrets followed by the caller's, without repeats and within limits."""
    candidates = list(_COMMON_SECRETS)
    seen = set(candidates)
    for entry in (wordlist or [])[:_MAX_WORDLIST_ENTRIES]:
        if not isinstance(entry, str) or len(entry) > _MAX_SECRET_CHARS or entry in seen:
            continue
        seen.add(entry)
        candidates.append(entry)
    return candidates


@tool
def jwt_crack_hmac_secret(token: str, wordlist: list[str] | None = None) -> dict:
    """Try a short list of common secrets against an HS256, HS384 or HS512 JWT. Sends nothing.

    For each candidate the signature is recomputed over the token's header and
    payload. The secret is reported only when the recomputed signature equals
    the token's. The built-in list holds a few dozen tutorial and default
    secrets; up to 10000 entries of ``wordlist`` (each at most 256 characters)
    are tried after it. For a real cracking run use hashcat in the Kali
    container.

    A found secret lets anyone sign tokens the server accepts. Confirm that
    against the target by signing a token and sending it with ``proxy_request``.

    Args:
        token: The JWT in compact form.
        wordlist: Extra candidate secrets to try after the built-in list.

    Returns:
        Dict with keys status, cracked, secret, algorithm, attempts and
        evidence. status is "cracked", "not_cracked", "not_implemented" (the
        token's algorithm is not HMAC, so there is no shared secret to find)
        or "error" (not a JWT, or no signature to compare with).
    """
    try:
        parsed = parse_jwt(token)
    except JwtFormatError as error:
        return _crack_result("error", f"not a JWT: {error}", "", None, 0)

    algorithm = parsed.algorithm
    digest = _HMAC_DIGESTS.get(algorithm)
    if digest is None:
        return _crack_result(
            "not_implemented",
            f"alg {algorithm or 'missing'} is not HS256, HS384 or HS512; "
            "only HMAC signatures have a shared secret to guess",
            algorithm,
            None,
            0,
        )
    if not parsed.signature_b64:
        return _crack_result(
            "error", "the token has no signature to compare with", algorithm, None, 0
        )
    signature = _base64url_decode(parsed.signature_b64)

    attempts = 0
    for candidate in _candidate_secrets(wordlist):
        attempts += 1
        recomputed = hmac.new(candidate.encode("utf-8"), parsed.signing_input, digest).digest()
        if hmac.compare_digest(recomputed, signature):
            return _crack_result(
                "cracked",
                f"the {algorithm} signature recomputed with the returned secret equals the "
                f"token's signature (candidate {attempts} of the list)",
                algorithm,
                candidate,
                attempts,
            )
    return _crack_result(
        "not_cracked",
        f"none of the {attempts} candidate secrets reproduces the token's {algorithm} "
        "signature; this says nothing about secrets outside the list",
        algorithm,
        None,
        attempts,
    )


def _crack_result(
    status: str, evidence: str, algorithm: str, secret: str | None, attempts: int
) -> dict[str, Any]:
    return {
        "status": status,
        "cracked": status == "cracked",
        "secret": secret,
        "algorithm": algorithm,
        "attempts": attempts,
        "evidence": evidence,
    }


def get_jwt_tools() -> list[Any]:
    """Return the JWT tools for API testing."""
    return [jwt_inspect, jwt_test_signature_checks, jwt_crack_hmac_secret]
