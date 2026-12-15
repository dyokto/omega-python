from __future__ import annotations

import httpx
import pytest

from dyokto_omega import (
    Action,
    AsyncClient,
    Client,
    Evaluation,
    EvaluationsSemantic,
    PDPError,
    ProtocolError,
    Resource,
    Subject,
)
from dyokto_omega._protocol import metadata_url

from .conftest import FakePDP

ALICE = Subject("user", "alice")
READ = Action("read")
DOC = Resource("doc", "a")

METADATA = {
    "policy_decision_point": "https://pdp.test",
    "access_evaluation_endpoint": "https://pdp.test/custom/eval",
    "access_evaluations_endpoint": "https://pdp.test/access/v1/evaluations",
    "search_subject_endpoint": "https://pdp.test/access/v1/search/subject",
    "unknown_parameter": "ignored",
}


@pytest.mark.parametrize(
    ("pdp", "url"),
    [
        ("https://pdp.test", "https://pdp.test/.well-known/authzen-configuration"),
        ("https://pdp.test/", "https://pdp.test/.well-known/authzen-configuration"),
        (
            "https://pdp.test/tenant1",
            "https://pdp.test/.well-known/authzen-configuration/tenant1",
        ),
    ],
)
def test_metadata_url_inserts_the_well_known_suffix(pdp: str, url: str) -> None:
    assert metadata_url(pdp) == url


@pytest.mark.parametrize("pdp", ["http://pdp.test", "https://pdp.test/?a=b", "https://p/#f"])
def test_metadata_url_rejects_non_https_or_query(pdp: str) -> None:
    with pytest.raises(ValueError, match=r"https|query"):
        metadata_url(pdp)


def _http(pdp: FakePDP) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(pdp.handle))


def test_discover_uses_the_advertised_endpoints(pdp: FakePDP) -> None:
    pdp.reply(METADATA)
    pdp.reply({"decision": True})
    client = Client.discover("https://pdp.test", http_client=_http(pdp))
    assert client.evaluate(ALICE, READ, DOC)
    assert str(pdp.requests[0].url) == "https://pdp.test/.well-known/authzen-configuration"
    assert "X-Request-ID" not in pdp.requests[0].headers
    assert str(pdp.requests[1].url) == "https://pdp.test/custom/eval"


def test_discover_refuses_a_different_pdp_identifier(pdp: FakePDP) -> None:
    # §9.2.3: the document MUST NOT be used.
    pdp.reply({**METADATA, "policy_decision_point": "https://evil.test"})
    with pytest.raises(ProtocolError, match="evil"):
        Client.discover("https://pdp.test", http_client=_http(pdp))


def test_discover_refuses_signed_metadata(pdp: FakePDP) -> None:
    pdp.reply({**METADATA, "signed_metadata": "eyJ..."})
    with pytest.raises(ProtocolError, match="signed_metadata"):
        Client.discover("https://pdp.test", http_client=_http(pdp))


def test_discover_reports_a_404(pdp: FakePDP) -> None:
    pdp.reply({"error": "not found"}, status=404)
    with pytest.raises(PDPError) as caught:
        Client.discover("https://pdp.test", http_client=_http(pdp))
    assert caught.value.status_code == 404


def test_discover_rejects_a_non_string_endpoint(pdp: FakePDP) -> None:
    pdp.reply({**METADATA, "search_action_endpoint": 7})
    with pytest.raises(ProtocolError, match="search_action_endpoint"):
        Client.discover("https://pdp.test", http_client=_http(pdp))


@pytest.mark.anyio
async def test_async_evaluate(async_client: AsyncClient, pdp: FakePDP) -> None:
    pdp.reply({"decision": False, "context": {"reasons": ["deny"]}})
    async with async_client as client:
        decision = await client.evaluate(ALICE, READ, DOC, request_id="a1")
    assert not decision
    assert decision.request_id == "a1"
    assert pdp.requests[0].headers["X-Request-ID"] == "a1"


@pytest.mark.anyio
async def test_async_batch_checks_the_semantic(async_client: AsyncClient, pdp: FakePDP) -> None:
    # permit_on_first_permit may only stop early on a permit.
    pdp.reply({"evaluations": [{"decision": False}]})
    with pytest.raises(ProtocolError, match="stopping decision"):
        await async_client.evaluate_many(
            [Evaluation(resource=DOC)] * 2,
            subject=ALICE,
            action=READ,
            semantic=EvaluationsSemantic.PERMIT_ON_FIRST_PERMIT,
        )


@pytest.mark.anyio
async def test_async_iter_follows_tokens(async_client: AsyncClient, pdp: FakePDP) -> None:
    pdp.reply({"results": [{"type": "user", "id": "a"}], "page": {"next_token": "t"}})
    pdp.reply({"results": [{"type": "user", "id": "b"}], "page": {"next_token": ""}})
    found = [s.id async for s in async_client.iter_subjects(READ, DOC, subject_type="user")]
    assert found == ["a", "b"]
    assert pdp.body(1)["page"] == {"token": "t"}


@pytest.mark.anyio
async def test_async_discover(pdp: FakePDP) -> None:
    pdp.reply(METADATA)
    pdp.reply({"results": [], "page": {"next_token": ""}})
    http = httpx.AsyncClient(transport=httpx.MockTransport(pdp.handle))
    client = await AsyncClient.discover("https://pdp.test", http_client=http)
    result = await client.search_subjects(READ, DOC, subject_type="user")
    assert result.results == ()
    await http.aclose()


@pytest.mark.parametrize(
    "url", ["http://pdp.test/access/v1/evaluation", "/access/v1/evaluation", "https:///x"]
)
def test_discover_refuses_a_non_https_endpoint(pdp: FakePDP, url: str) -> None:
    # §10.1: an https PDP must not send us to a cleartext endpoint.
    pdp.reply({**METADATA, "access_evaluation_endpoint": url})
    with pytest.raises(ProtocolError, match="not an absolute https URL"):
        Client.discover("https://pdp.test", http_client=_http(pdp))
    assert len(pdp.requests) == 1


def test_discover_requires_the_evaluation_endpoint(pdp: FakePDP) -> None:
    metadata = {k: v for k, v in METADATA.items() if k != "access_evaluation_endpoint"}
    pdp.reply(metadata)
    with pytest.raises(ProtocolError, match="access_evaluation_endpoint is missing"):
        Client.discover("https://pdp.test", http_client=_http(pdp))
