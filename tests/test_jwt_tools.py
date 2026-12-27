"""JWT tools: inspect a token, test an endpoint's signature check, try weak HMAC secrets.

Every request goes to a server started by the test on 127.0.0.1. Each "is
reported" test has a fixture that really has the weakness, and is paired with
fixtures that verify properly or answer everything the same way, which must
not be reported.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from clearwing.agent.tools.recon import finding_check_tools, jwt_tools
from clearwing.agent.tools.recon.finding_check_tools import record_http_finding, replay_finding
from clearwing.agent.tools.recon.jwt_tools import (
    inspect_parsed_jwt,
    jwt_crack_hmac_secret,
    jwt_inspect,
    jwt_test_signature_checks,
    parse_jwt,
)
from clearwing.agent.tools.recon.proxy_tools import _proxy_history

# Random on every run, so no wordlist can hold it.
SERVER_SECRET = secrets.token_hex(16)
DIGESTS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
FAR_FUTURE = 99_999_999_999


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_json(value) -> str:
    return b64url(json.dumps(value, separators=(",", ":")).encode())


def decode_part(part: str):
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def make_token(claims: dict, secret: str = SERVER_SECRET, alg: str = "HS256", **header) -> str:
    """Sign a JWT the way a real issuer does."""
    signing_input = f"{b64url_json({'alg': alg, 'typ': 'JWT', **header})}.{b64url_json(claims)}"
    signature = hmac.new(secret.encode(), signing_input.encode(), DIGESTS[alg]).digest()
    return f"{signing_input}.{b64url(signature)}"


def valid_token() -> str:
    return make_token({"sub": "alice", "exp": FAR_FUTURE})


class _ApiServer(ThreadingHTTPServer):
    """A local API with one protected endpoint. ``mode`` picks how it treats the token.

    verifies:        checks the HS256 signature; 401 for a missing or bad token.
    no_verify:       reads the claims and never checks the signature.
    trusts_alg_none: checks HS256 signatures but accepts alg "none" unsigned.
    open:            answers 200 with the same body to everything.
    soft_error:      verifies; a bad token gets 200 with an error body, no token gets 401.
    same_status:     verifies; a bad or missing token gets 200 with an error body.
    """

    mode = "verifies"

    def stop(self) -> None:
        self.shutdown()
        self.server_close()


def _token_is_valid(token: str, mode: str) -> bool:
    """Decide whether the fixture accepts a token in the given mode."""
    try:
        header_b64, payload_b64, signature_b64 = token.split(".")
        header = decode_part(header_b64)
        decode_part(payload_b64)
    except ValueError:
        return False
    if mode == "no_verify":
        return True
    if mode == "trusts_alg_none" and header.get("alg") == "none":
        return True
    if header.get("alg") != "HS256":
        return False
    expected = hmac.new(
        SERVER_SECRET.encode(), f"{header_b64}.{payload_b64}".encode(), hashlib.sha256
    ).digest()
    return hmac.compare_digest(b64url(expected), signature_b64)


class _ApiHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        mode = self.server.mode
        profile = json.dumps({"user": "alice", "plan": "pro"})
        if mode == "open":
            self._reply(200, profile)
            return

        authorization = self.headers.get("Authorization", "")
        if not authorization.startswith("Bearer "):
            if mode == "same_status":
                self._reply(200, '{"error": "login required"}')
            else:
                self._reply(401, '{"error": "login required"}')
        elif _token_is_valid(authorization[len("Bearer ") :], mode):
            self._reply(200, profile)
        elif mode in ("soft_error", "same_status"):
            self._reply(200, '{"error": "invalid token"}')
        else:
            self._reply(401, '{"error": "invalid token"}')

    def _reply(self, status: int, body: str) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args) -> None:
        """Keep the test output free of access-log lines."""


@pytest.fixture
def api():
    server = _ApiServer(("127.0.0.1", 0), _ApiHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    server.url = f"http://127.0.0.1:{server.server_address[1]}/api/me"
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


def _test_signature(api, token: str | None = None) -> dict:
    return jwt_test_signature_checks.invoke({"url": api.url, "token": token or valid_token()})


def _outcomes(result: dict) -> dict:
    return {seen["variant"]: seen.get("outcome") for seen in result["observations"]}


class TestJwtInspect:
    def test_reports_algorithm_claims_and_key_references(self):
        token = make_token(
            {"sub": "alice", "exp": FAR_FUTURE, "iat": 1_600_000_000},
            kid="key-1",
            jku="https://issuer.example/keys.json",
        )
        result = jwt_inspect.invoke({"token": token})

        assert result["status"] == "decoded"
        assert result["algorithm"] == "HS256"
        assert result["claims"]["sub"] == "alice"
        assert result["signature_present"] is True
        assert result["key_reference_headers"] == ["kid", "jku"]
        assert result["time_claims"]["exp"] == {
            "present": True,
            "value": FAR_FUTURE,
            "status": "valid",
        }
        assert result["time_claims"]["iat"]["status"] == "in_the_past"
        assert result["time_claims"]["nbf"] == {"present": False}
        assert result["problems"] == []
        assert "HS256" in result["evidence"]

    def test_sends_no_request(self):
        jwt_inspect.invoke({"token": valid_token()})
        assert _proxy_history.count == 0

    def test_time_claims_are_judged_against_the_clock(self):
        parsed = parse_jwt(make_token({"exp": 1000, "nbf": 3000, "iat": 4000}))

        at_2000 = inspect_parsed_jwt(parsed, now=2000)
        assert at_2000["time_claims"]["exp"]["status"] == "expired"
        assert at_2000["time_claims"]["nbf"]["status"] == "not_yet_valid"
        assert at_2000["time_claims"]["iat"]["status"] == "in_the_future"
        assert 'the "exp" claim is expired' in at_2000["problems"]

        at_500 = inspect_parsed_jwt(parsed, now=500)
        assert at_500["time_claims"]["exp"]["status"] == "valid"

        at_5000 = inspect_parsed_jwt(parsed, now=5000)
        assert at_5000["time_claims"]["nbf"]["status"] == "active"
        assert at_5000["time_claims"]["iat"]["status"] == "in_the_past"

    def test_missing_exp_is_a_problem(self):
        result = jwt_inspect.invoke({"token": make_token({"sub": "alice"})})
        assert any('no "exp" claim' in problem for problem in result["problems"])

    def test_non_numeric_exp_is_not_read_as_a_time(self):
        for value in ("tomorrow", True, None):
            result = jwt_inspect.invoke({"token": make_token({"exp": value})})
            assert result["time_claims"]["exp"]["status"] == "not_a_number"
            assert 'the "exp" claim is not a number' in result["problems"]

    def test_unsigned_token_is_flagged(self):
        token = (
            f"{b64url_json({'alg': 'none'})}.{b64url_json({'sub': 'alice', 'exp': FAR_FUTURE})}."
        )
        result = jwt_inspect.invoke({"token": token})
        assert result["algorithm"] == "none"
        assert result["signature_present"] is False
        assert result["problems"] == ['the header says alg "none": the token is unsigned']

    def test_signed_algorithm_with_empty_signature_is_flagged(self):
        signed = make_token({"exp": FAR_FUTURE})
        stripped = signed.rsplit(".", 1)[0] + "."
        result = jwt_inspect.invoke({"token": stripped})
        assert result["problems"] == ["the header says alg 'HS256' but the signature is empty"]

    @pytest.mark.parametrize(
        ("token", "reason"),
        [
            ("", "empty"),
            ("not-a-token", "three dot-separated parts, this has 1"),
            ("a.b", "three dot-separated parts, this has 2"),
            ("a.b.c.d.e", "encrypted JWE"),
            ("@@@.e30.sig", "header is not base64url-encoded JSON"),
            (f"{b64url(b'not json')}.e30.sig", "header is not base64url-encoded JSON"),
            (f"{b64url_json(['HS256'])}.e30.sig", "header is JSON but not an object"),
            (f"{b64url_json({'alg': 'HS256'})}.{b64url_json(7)}.sig", "payload is JSON but not"),
            (f"{b64url_json({'alg': 'HS256'})}.e30.s!g", "signature is not base64url"),
            ("e30." + "A" * 9000 + ".sig", "longer than 8192"),
        ],
    )
    def test_malformed_token_is_an_error(self, token, reason):
        result = jwt_inspect.invoke({"token": token})
        assert result["status"] == "error"
        assert reason in result["evidence"]
        assert "claims" not in result

    def test_stray_character_inside_a_part_is_not_skipped(self):
        """Python's base64 drops unknown characters unless told not to."""
        header_b64, payload_b64, signature_b64 = valid_token().split(".")
        damaged_header = f"{header_b64[:4]}!{header_b64[4:]}.{payload_b64}.{signature_b64}"
        damaged_signature = f"{header_b64}.{payload_b64}.{signature_b64[:4]}!{signature_b64[4:]}"

        assert jwt_inspect.invoke({"token": damaged_header})["status"] == "error"
        assert jwt_inspect.invoke({"token": damaged_signature})["status"] == "error"


class TestJwtSignatureChecks:
    def test_endpoint_that_skips_the_signature_check_is_reported(self, api):
        api.mode = "no_verify"
        result = _test_signature(api)

        assert result["status"] == "signature_not_verified"
        assert result["vulnerable"] is True
        assert _outcomes(result) == {
            "original_token": None,
            "no_token": "rejected",
            "altered_claim": "accepted",
            "alg_none": "accepted",
        }
        assert "an added claim and the original signature" in result["evidence"]
        assert _proxy_history.count == 4

    def test_forged_token_keeps_the_signature_and_changes_the_claims(self, api):
        api.mode = "no_verify"
        original = valid_token()
        result = _test_signature(api, original)

        forged = result["finding_check"]["headers"]["Authorization"].removeprefix("Bearer ")
        original_header, original_payload, original_signature = original.split(".")
        forged_header, forged_payload, forged_signature = forged.split(".")
        assert forged_header == original_header
        assert forged_signature == original_signature
        assert forged_payload != original_payload
        assert decode_part(forged_payload) == {
            "sub": "alice",
            "exp": FAR_FUTURE,
            "clearwing_probe": "1",
        }

    def test_finding_check_records_and_replays(self, api):
        api.mode = "no_verify"
        check = _test_signature(api)["finding_check"]

        finding = record_http_finding.invoke(check)
        assert finding["evidence_level"] == "observed"
        assert finding["severity"] == "high"
        assert finding["last_check"]["expectation_text_in_request"] is False

        replayed = replay_finding.invoke({"finding_id": finding["id"]})
        assert replayed["evidence_level"] == "reproduced"

    def test_recorded_finding_stops_passing_once_the_server_verifies(self, api):
        api.mode = "no_verify"
        finding = record_http_finding.invoke(_test_signature(api)["finding_check"])

        api.mode = "verifies"
        replayed = replay_finding.invoke({"finding_id": finding["id"]})
        assert replayed["last_check"]["passed"] is False
        assert replayed["evidence_level"] == "observed"

    def test_alg_none_alone_is_reported(self, api):
        api.mode = "trusts_alg_none"
        result = _test_signature(api)

        assert result["status"] == "signature_not_verified"
        assert result["vulnerable"] is True
        assert _outcomes(result)["altered_claim"] == "rejected"
        assert _outcomes(result)["alg_none"] == "accepted"

        forged = result["finding_check"]["headers"]["Authorization"].removeprefix("Bearer ")
        header_b64, _, signature_b64 = forged.split(".")
        assert decode_part(header_b64)["alg"] == "none"
        assert signature_b64 == ""
        assert record_http_finding.invoke(result["finding_check"])["evidence_level"] == "observed"

    def test_endpoint_that_verifies_is_not_reported(self, api):
        api.mode = "verifies"
        result = _test_signature(api)

        assert result["status"] == "forgeries_rejected"
        assert result["vulnerable"] is False
        assert result["finding_check"] is None
        assert _outcomes(result)["altered_claim"] == "rejected"
        assert _outcomes(result)["alg_none"] == "rejected"

    def test_server_that_answers_everything_is_not_reported(self, api):
        """The trap: with no token rejected, an accepted forgery proves nothing."""
        api.mode = "open"
        result = _test_signature(api)

        assert result["status"] == "endpoint_not_protected"
        assert result["vulnerable"] is False
        assert result["finding_check"] is None
        assert "does not require the token" in result["evidence"]
        # The forged tokens are not sent once the endpoint is known to be open.
        assert _proxy_history.count == 2

    def test_error_body_with_the_success_status_is_not_acceptance(self, api):
        """A verifying server that answers a bad token with 200 and an error message."""
        api.mode = "soft_error"
        result = _test_signature(api)

        assert result["status"] == "inconclusive"
        assert result["vulnerable"] is False
        assert result["finding_check"] is None
        assert _outcomes(result)["altered_claim"] == "unclear"
        assert _outcomes(result)["alg_none"] == "unclear"

    def test_same_status_without_a_token_is_inconclusive(self, api):
        api.mode = "same_status"
        result = _test_signature(api)

        assert result["status"] == "inconclusive"
        assert result["vulnerable"] is False
        assert "different bodies" in result["evidence"]
        assert _proxy_history.count == 2

    def test_token_the_endpoint_refuses_cannot_be_tested(self, api):
        api.mode = "verifies"
        result = _test_signature(api, make_token({"sub": "alice"}, secret="some other key"))

        assert result["status"] == "token_not_accepted"
        assert result["vulnerable"] is False
        assert "status 401" in result["evidence"]
        assert _proxy_history.count == 1

    def test_unreachable_endpoint_is_inconclusive(self, api):
        api.stop()
        result = _test_signature(api)

        assert result["status"] == "inconclusive"
        assert result["vulnerable"] is False
        assert "failed" in result["evidence"]

    @pytest.mark.parametrize(
        ("url", "token"),
        [
            ("http://127.0.0.1:9/api", "not-a-jwt"),
            ("ftp://127.0.0.1/api", None),
            ("not a url", None),
        ],
    )
    def test_malformed_input_sends_nothing(self, url, token):
        result = jwt_test_signature_checks.invoke({"url": url, "token": token or valid_token()})

        assert result["status"] == "error"
        assert result["vulnerable"] is False
        assert result["observations"] == []
        assert _proxy_history.count == 0

    def test_requests_use_the_given_method(self, api):
        api.mode = "verifies"
        jwt_test_signature_checks.invoke({"url": api.url, "token": valid_token(), "method": "get"})
        assert {entry.method for entry in _proxy_history.get_all()} == {"GET"}


class TestJwtCrackHmacSecret:
    def test_common_secret_is_found(self):
        result = jwt_crack_hmac_secret.invoke({"token": make_token({"sub": "a"}, secret="secret")})

        assert result["status"] == "cracked"
        assert result["cracked"] is True
        assert result["secret"] == "secret"
        assert result["algorithm"] == "HS256"
        assert _proxy_history.count == 0

    @pytest.mark.parametrize("alg", ["HS256", "HS384", "HS512"])
    def test_secret_from_the_callers_wordlist_is_found(self, alg):
        # A made-up word for the fixture, not a credential.
        token = make_token({"sub": "a"}, secret="acme-prod-2024", alg=alg)  # gitleaks:allow
        result = jwt_crack_hmac_secret.invoke(
            {"token": token, "wordlist": ["acme", "acme-prod-2024", "acme-dev"]}
        )

        assert result["cracked"] is True
        assert result["secret"] == "acme-prod-2024"
        assert result["algorithm"] == alg

    def test_found_secret_really_signs_the_token(self):
        token = make_token({"sub": "a", "role": "user"}, secret="changeme")
        secret = jwt_crack_hmac_secret.invoke({"token": token})["secret"]
        assert make_token({"sub": "a", "role": "user"}, secret=secret) == token

    def test_strong_secret_is_not_reported(self):
        result = jwt_crack_hmac_secret.invoke({"token": valid_token(), "wordlist": ["a", "b"]})

        assert result["status"] == "not_cracked"
        assert result["cracked"] is False
        assert result["secret"] is None
        assert result["attempts"] == len(jwt_tools._COMMON_SECRETS) + 2

    def test_garbage_signature_is_not_reported(self):
        """The trap: a signature that no secret produces must not match anything."""
        header_and_payload = make_token({"sub": "a"}, secret="secret").rsplit(".", 1)[0]
        token = f"{header_and_payload}.{b64url(b'x' * 32)}"
        result = jwt_crack_hmac_secret.invoke({"token": token})

        assert result["cracked"] is False
        assert result["secret"] is None

    def test_digest_follows_the_header_algorithm(self):
        """An HS256 signature under a header that says HS512 is not a match."""
        signed = make_token({"sub": "a"}, secret="secret")
        _, payload_b64, signature_b64 = signed.split(".")
        token = f"{b64url_json({'alg': 'HS512', 'typ': 'JWT'})}.{payload_b64}.{signature_b64}"

        assert jwt_crack_hmac_secret.invoke({"token": token})["cracked"] is False

    def test_wordlist_is_bounded(self):
        token = make_token({"sub": "a"}, secret="the-real-one")
        filler = [f"guess-{number}" for number in range(jwt_tools._MAX_WORDLIST_ENTRIES)]

        beyond_the_limit = jwt_crack_hmac_secret.invoke(
            {"token": token, "wordlist": filler + ["the-real-one"]}
        )
        assert beyond_the_limit["cracked"] is False
        assert beyond_the_limit["attempts"] == len(jwt_tools._COMMON_SECRETS) + len(filler)

        within_the_limit = jwt_crack_hmac_secret.invoke(
            {"token": token, "wordlist": filler[:-1] + ["the-real-one"]}
        )
        assert within_the_limit["cracked"] is True

    def test_overlong_candidates_are_skipped(self):
        long_secret = "k" * (jwt_tools._MAX_SECRET_CHARS + 1)
        token = make_token({"sub": "a"}, secret=long_secret)
        result = jwt_crack_hmac_secret.invoke({"token": token, "wordlist": [long_secret]})

        assert result["cracked"] is False
        assert result["attempts"] == len(jwt_tools._COMMON_SECRETS)

    @pytest.mark.parametrize("alg", ["RS256", "ES256", "none"])
    def test_non_hmac_algorithm_is_not_implemented(self, alg):
        token = f"{b64url_json({'alg': alg})}.{b64url_json({'sub': 'a'})}.{b64url(b'signature')}"
        result = jwt_crack_hmac_secret.invoke({"token": token})

        assert result["status"] == "not_implemented"
        assert result["cracked"] is False
        assert result["attempts"] == 0
        assert alg in result["evidence"]

    def test_token_without_a_signature_is_an_error(self):
        token = make_token({"sub": "a"}, secret="secret").rsplit(".", 1)[0] + "."
        result = jwt_crack_hmac_secret.invoke({"token": token})

        assert result["status"] == "error"
        assert result["cracked"] is False

    def test_malformed_token_is_an_error(self):
        result = jwt_crack_hmac_secret.invoke({"token": "only.two"})
        assert result["status"] == "error"
        assert result["cracked"] is False
        assert result["secret"] is None
