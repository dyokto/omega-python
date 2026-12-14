"""Against a real omega server over plain HTTP. Run by scripts/e2e.sh."""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest
from spiffe import WorkloadApiClient, X509Source

from dyokto_omega import (
    Action,
    AsyncClient,
    Client,
    Evaluation,
    EvaluationsSemantic,
    Page,
    PDPError,
    Resource,
    Subject,
)
from dyokto_omega.spiffe import workload_subject

URL = os.environ.get("OMEGA_E2E_URL", "")
pytestmark = [
    pytest.mark.e2e,
    pytest.mark.skipif(not URL, reason="OMEGA_E2E_URL not set; run scripts/e2e.sh"),
]

ALICE = Subject("User", "alice")
CAROL = Subject("User", "carol")
READ = Action("read")
DOC_A = Resource("Doc", "a")


@pytest.fixture
def client() -> Iterator[Client]:
    with Client(URL) as client:
        yield client


def test_allow_carries_the_deciding_policy(client: Client) -> None:
    decision = client.evaluate(ALICE, READ, DOC_A, request_id="e2e-allow")
    assert decision.decision is True
    assert decision.context is not None
    assert decision.context["reasons"] == ["readers-read-public"]
    assert decision.request_id == "e2e-allow"


def test_deny_without_a_matching_policy(client: Client) -> None:
    decision = client.evaluate(CAROL, READ, DOC_A)
    assert decision.decision is False
    assert decision.context is None


def test_forbid_wins(client: Client) -> None:
    decision = client.evaluate(ALICE, Action("delete"), DOC_A)
    assert decision.decision is False
    assert decision.context is not None
    assert decision.context["reasons"] == ["nobody-deletes"]


def test_batch_short_circuits_on_the_first_deny(client: Client) -> None:
    result = client.evaluate_many(
        [
            Evaluation(resource=DOC_A),
            Evaluation(resource=Resource("Doc", "secret")),
            Evaluation(resource=Resource("Doc", "b")),
        ],
        subject=ALICE,
        action=READ,
        semantic=EvaluationsSemantic.DENY_ON_FIRST_DENY,
    )
    assert [d.decision for d in result] == [True, False]


def test_batch_execute_all(client: Client) -> None:
    result = client.evaluate_many(
        [Evaluation(subject=ALICE), Evaluation(subject=CAROL)], action=READ, resource=DOC_A
    )
    assert [d.decision for d in result] == [True, False]


def test_subject_search_walks_every_page(client: Client) -> None:
    found = list(client.iter_subjects(READ, DOC_A, subject_type="User", limit=1))
    assert sorted(s.id for s in found) == ["alice", "bob"]


def test_subject_search_first_page_has_a_token(client: Client) -> None:
    result = client.search_subjects(READ, DOC_A, subject_type="User", page=Page(limit=1))
    assert result.next_token != ""


def test_subject_search_with_candidates(client: Client) -> None:
    result = client.search_subjects(READ, DOC_A, candidates=[ALICE, CAROL])
    assert result.results == (ALICE,)


def test_resource_and_action_search(client: Client) -> None:
    resources = list(client.iter_resources(Subject("User", "bob"), READ, resource_type="Doc"))
    assert sorted(r.id for r in resources) == ["a", "b"]
    actions = client.search_actions(ALICE, DOC_A)
    assert sorted(a.name for a in actions.results) == ["read", "write"]


def test_unknown_search_type_is_a_400(client: Client) -> None:
    with pytest.raises(PDPError) as caught:
        client.search_subjects(READ, DOC_A, subject_type="Nope", request_id="e2e-400")
    assert caught.value.status_code == 400
    assert "Nope" in caught.value.message
    assert caught.value.request_id == "e2e-400"


@pytest.mark.anyio
async def test_async_client() -> None:
    async with AsyncClient(URL) as client:
        assert await client.evaluate(ALICE, READ, DOC_A)
        found = [a.name async for a in client.iter_actions(ALICE, DOC_A, limit=1)]
    assert sorted(found) == ["read", "write"]


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def test_workload_identity_from_the_agent(client: Client) -> None:
    expected = os.environ["OMEGA_E2E_SPIFFE_ID"]
    with X509Source() as source:
        svid = source.get_x509_context().default_svid
        assert str(svid.spiffe_id) == expected
        subject = workload_subject(svid.spiffe_id)
    assert client.evaluate(subject, READ, Resource("Doc", "report"))
    assert not client.evaluate(subject, READ, DOC_A)
    with WorkloadApiClient() as workload_api:
        jwt = workload_api.fetch_jwt_svid(audience={"omega-python-e2e"})
    assert str(jwt.spiffe_id) == expected
