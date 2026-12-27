# API Testing (JWT and GraphQL)

API testing covers the two places where web APIs most often trust the client: the JWT that says who the caller is, and the GraphQL endpoint that lets the caller choose what to ask for. This playbook gives the order to work in: inspect, test, record the finding with a replayable check, then replay it.

## Order of Work

1. **Inspect** what you have without sending anything (`jwt_inspect`).
2. **Test** the endpoint with the dedicated tool (`jwt_test_signature_checks`, `jwt_crack_hmac_secret`, `graphql_probe`, `graphql_test_limits`).
3. **Record** what a tool found: pass its `finding_check` unchanged to `record_http_finding`.
4. **Replay** with `replay_finding` so the finding reaches the level "reproduced".

Every tool sends its requests through the proxy, so `proxy_get_history` shows exactly what was sent. A tool result is a claim only as far as its `evidence` text goes. If `status` is "inconclusive", say so in the report; do not round it up.

## JWT

### Step 1: Inspect

Find tokens in a login response or in the proxy history (`proxy_get_history`, `proxy_get_request`), then:

```
jwt_inspect(token="eyJhbGciOi...")
```

Read from the result:

- `algorithm`: HS256/HS384/HS512 mean a shared secret (try Step 3). RS*/ES*/PS* mean a key pair. "none" means the token is unsigned.
- `key_reference_headers`: `kid`, `jku`, `x5u`, `jwk`, `x5c` tell the server where to find the key. Each is a place to test for key injection by hand with `proxy_request`.
- `time_claims`: an expired token that the endpoint still accepts is a finding of its own. A token with no `exp` never expires.
- `claims`: role, tenant and user id claims are what an attacker would change once signing is broken.

### Step 2: Test the signature check

```
jwt_test_signature_checks(url="https://target/api/me", token="eyJhbGciOi...")
```

The tool sends the original token, no token, the token with an added claim and the original signature, and unsigned tokens with alg `none`, `None` and `NONE`. Use an endpoint that only reads, with GET: it is requested up to six times. Read `status`:

| status | Meaning | Next step |
|--------|---------|-----------|
| `signature_not_verified` | A forged token got the same status and body as the original | Record it (below) |
| `forgeries_rejected` | Every forged token got a different status | Go to Step 3 |
| `endpoint_not_protected` | Same answer with and without a token | Pick an endpoint that needs the token; check whether this one should |
| `token_not_accepted` | The original token did not get a 2xx | Get a fresh token |
| `inconclusive` | The responses do not allow a conclusion (empty or very long bodies, a rate limit, same status with a different body) | Read each `reason` in `observations`; try another endpoint or compare by hand |

### Step 3: Try weak HMAC secrets

Only for HS256, HS384 and HS512:

```
jwt_crack_hmac_secret(token="eyJhbGciOi...", wordlist=["acme", "acme-prod"])
```

Add words from the target (company, product and host names) to `wordlist`. A `cracked` result is proven offline: the recomputed signature equals the token's. To prove the impact, sign a token with changed claims using the secret and send it with `proxy_request`. For a real wordlist run use hashcat mode 16500 in the Kali container.

### Further manual tests

These have no dedicated tool. Use `proxy_request` and record with `record_http_finding`:

- Algorithm confusion: an RS256 token re-signed as HS256 with the public key as the secret.
- `kid` injection: path traversal (`../../dev/null`) or SQL in the `kid` header.
- `jku` / `x5u` pointing at a key you host.
- Expired tokens, and tokens with `exp` removed.

## GraphQL

### Step 1: Find the endpoint

Common paths: `/graphql`, `/api/graphql`, `/v1/graphql`, `/graphiql`, `/query`.

```
graphql_probe(url="https://target/graphql")
```

`is_graphql` is true only if `{__typename}` returns a type name and a request that is not GraphQL does not. `introspection_enabled` is true only if the schema query returns a real root query type. With introspection on, `schema` lists type names and the fields of the root query type; read those for sensitive names (admin, internal, debug, token, password).

`introspection_enabled` is null when the query got no answer (a rate limit or server error); try again later. A schema listing longer than 10000 characters is not summarized. Read it in pieces:

```
proxy_request(method="POST", url="https://target/graphql",
              headers={"Content-Type": "application/json"},
              body='{"query":"{__type(name:\"User\"){fields{name type{name kind}}}}"}')
```

### Step 2: Observe the limits

```
graphql_test_limits(url="https://target/graphql")
```

It reports whether an array of two queries is answered (batching), whether five aliases of one field are answered, and whether a query nested 10 levels deep is answered. These are observations about the configuration, not findings: accepted batching or aliases let one HTTP request carry many login or OTP attempts past a per-request rate limit, and no depth limit allows expensive nested queries. Do not send large batches or deep queries to prove it; that is a denial-of-service test and needs explicit authorization.

### Step 3: Test authorization by hand

With the schema known, test each query and mutation as a low-privilege user and without a token, as in the `idor` and `auth_bypass` skills. Field-level authorization is the most common GraphQL flaw and no tool can guess which fields should be private.

## Record and Replay

When a tool returns a `finding_check`, it is the argument set for `record_http_finding`:

```
result = jwt_test_signature_checks(url=..., token=...)
finding = record_http_finding(**result["finding_check"])   # evidence_level "observed"
replay_finding(finding_id=finding["id"])                    # evidence_level "reproduced"
```

The check carries the proving request, the expected status and text, and a control request on the same endpoint that must not meet the expectation (no token for JWT, a plain `{__typename}` query for introspection). If the first send does not pass, the finding stays at "suspicion" and `last_check` says why.

For anything found by hand, build the same kind of check yourself: one request that shows the issue, an expectation only the issue can produce, and a control that must not show it.

## Remediation Checks

- Verify every JWT signature with a fixed algorithm list; never read the algorithm from the token alone and never accept "none".
- Use a random HMAC secret of at least 256 bits, or asymmetric keys.
- Require and check `exp`; keep token lifetimes short.
- Resolve `kid` against a fixed key set; ignore `jku`, `x5u` and `jwk` from the token.
- Disable GraphQL introspection in production unless the API is public.
- Limit query depth, alias count and batch size, and rate-limit per operation, not per HTTP request.
