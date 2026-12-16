# omega-python

[![CI](https://github.com/dyokto/omega-python/actions/workflows/ci.yml/badge.svg)](https://github.com/dyokto/omega-python/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

> [!NOTE]
> Archived on 2026-12-17. Nobody was using it, and the work goes to [dyokto/visado](https://github.com/dyokto/visado) and [dyokto/demo](https://github.com/dyokto/demo) for now. The code still works against the omega version it was tested with. Open an issue on [dyokto/omega](https://github.com/dyokto/omega) if you need it back.

A Python client for [omega](https://github.com/dyokto/omega)'s authorization API, the [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0-final.html), with the workload's identity taken from the SPIFFE Workload API that `omega agent` serves.

Status: **pre-alpha**, not published to PyPI. The API may change.

## What works

- Access Evaluation (§6), Access Evaluations with defaults and the three `evaluations_semantic` values (§7), and Subject, Resource and Action Search with pagination (§8), as sync `Client` and asyncio `AsyncClient`.
- Typed request and response models (§5). Responses are checked strictly: a non-boolean `decision`, a missing `next_token`, or a batch response that the requested semantic cannot produce raises `ProtocolError` instead of being read as a decision.
- `X-Request-ID` (§10.1.3): every request carries one (a UUID unless you pass your own), and an answer whose echo is missing or different is refused.
- PDP metadata discovery from `/.well-known/authzen-configuration` (§9), validated as §9.2.3 requires.
- omega's candidate-list search extension (`subjects`, `resources`, `actions`), for servers started without `--authzen-search-entity-store`.
- Mutual TLS with the workload's X.509-SVID for omega servers started with `--require-auth`. The SVID comes from `omega agent` through [py-spiffe](https://github.com/HewlettPackard/py-spiffe), and a rotated SVID is used for new connections.

CI runs the tests against a real `omega server` and `omega agent` (v0.17.0), over plain HTTP and over mTLS: see [scripts/e2e.sh](scripts/e2e.sh).

## What does not

- Signed PDP metadata (§9.1.3). A document with `signed_metadata` is refused, since this client cannot verify it.
- PDP capabilities (§9.1.2) and `page.properties` (§8.2.1) are read but not acted on.
- Retries. A `503` from a non-leader omega replica is raised as `PDPError` with `retry_after_s`; retrying is up to you.
- Splitting large batches. omega accepts at most 100 evaluations per request.
- Verifying the server with SPIFFE trust bundles. omega's HTTP API presents the operator's `--tls-cert`, so the server is verified against a CA file or the system store.

## Install

From a checkout, with [uv](https://docs.astral.sh/uv/):

```bash
uv add "dyokto-omega[spiffe] @ git+https://github.com/dyokto/omega-python"
```

Leave out `[spiffe]` if you do not need the Workload API; it pulls in gRPC.

## Use

```python
from dyokto_omega import Action, Client, Evaluation, EvaluationsSemantic, Resource, Subject

with Client("http://127.0.0.1:8080") as omega:
    alice = Subject("User", "alice")
    read = Action("read")

    if omega.evaluate(alice, read, Resource("Doc", "a")):
        print("allowed")

    batch = omega.evaluate_many(
        [Evaluation(resource=Resource("Doc", "a")), Evaluation(resource=Resource("Doc", "b"))],
        subject=alice,
        action=read,
        semantic=EvaluationsSemantic.DENY_ON_FIRST_DENY,
    )
    print([d.decision for d in batch])

    for doc in omega.iter_resources(alice, read, resource_type="Doc"):
        print(doc.id)
```

A deny is a `Decision` whose `bool()` is `False`, not an exception. Errors all derive from `OmegaError`; treat any of them as a deny.

Calling an omega server that runs with `--require-auth`, as the workload `omega agent` attested:

```python
import httpx
from spiffe import X509Source

from dyokto_omega import Action, Client, Resource
from dyokto_omega.spiffe import mtls_transport, workload_subject

# Reads SPIFFE_ENDPOINT_SOCKET, e.g. unix:///run/omega/agent.sock
with X509Source() as source:
    me = workload_subject(source.get_x509_context().default_svid.spiffe_id)
    transport = mtls_transport(source, cafile="omega-server-ca.pem")
    with httpx.Client(transport=transport) as http:
        omega = Client("https://omega.example:8443", http_client=http)
        print(omega.evaluate(me, Action("read"), Resource("Doc", "report")).decision)
```

`AsyncClient` has the same methods as coroutines; use `async_mtls_transport` with `httpx.AsyncClient`.

## Deviations

- omega rejects `properties` on an action (its schema is `{name}`), which §5.3 allows. The client sends them if you set them.
- Search over the spec's pattern (`subject_type=`, `resource_type=`, or no action candidates) needs omega's `--authzen-search-entity-store`. Without it, pass `candidates=`; that is an omega extension, not AuthZEN.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache-2.0](LICENSE)
