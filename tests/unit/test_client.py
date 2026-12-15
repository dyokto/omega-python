from __future__ import annotations

import httpx
import pytest

from dyokto_omega import (
    Action,
    Client,
    EndpointNotSupportedError,
    Evaluation,
    EvaluationsSemantic,
    Page,
    PDPError,
    PDPMetadata,
    ProtocolError,
    Resource,
    Subject,
    TransportError,
)

from .conftest import BASE, FakePDP

ALICE = Subject("user", "alice")
READ = Action("read")
DOC = Resource("doc", "a")


def test_evaluate_sends_the_spec_shape(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"decision": True, "context": {"reasons": ["p1"]}})
    decision = client.evaluate(
        Subject("user", "alice", {"dept": "eng"}), READ, DOC, {"ip": "10.0.0.1"}
    )
    request = pdp.requests[0]
    assert request.method == "POST"
    assert str(request.url) == f"{BASE}/access/v1/evaluation"
    assert request.headers["Content-Type"] == "application/json"
    assert pdp.body() == {
        "subject": {"type": "user", "id": "alice", "properties": {"dept": "eng"}},
        "action": {"name": "read"},
        "resource": {"type": "doc", "id": "a"},
        "context": {"ip": "10.0.0.1"},
    }
    assert decision.decision is True
    assert decision
    assert decision.context == {"reasons": ["p1"]}
    assert decision.request_id == request.headers["X-Request-ID"]


def test_a_deny_is_a_falsy_decision_not_an_error(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"decision": False})
    decision = client.evaluate(ALICE, READ, DOC)
    assert decision.decision is False
    assert not decision
    assert decision.context is None


def test_caller_chosen_request_id_is_sent(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"decision": True})
    decision = client.evaluate(ALICE, READ, DOC, request_id="req-42")
    assert pdp.requests[0].headers["X-Request-ID"] == "req-42"
    assert decision.request_id == "req-42"


def test_each_call_gets_a_fresh_request_id(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"decision": True})
    pdp.reply({"decision": True})
    client.evaluate(ALICE, READ, DOC)
    client.evaluate(ALICE, READ, DOC)
    first, second = (r.headers["X-Request-ID"] for r in pdp.requests)
    assert first != second


def test_missing_request_id_echo_is_refused(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"decision": True}, echo=False)
    with pytest.raises(ProtocolError, match="X-Request-ID"):
        client.evaluate(ALICE, READ, DOC)


def test_changed_request_id_echo_is_refused(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"decision": True}, echo=False, headers={"X-Request-ID": "someone-else"})
    with pytest.raises(ProtocolError, match="someone-else"):
        client.evaluate(ALICE, READ, DOC, request_id="mine")


@pytest.mark.parametrize("value", ["true", 1, None, "yes"])
def test_a_non_boolean_decision_is_refused(client: Client, pdp: FakePDP, value: object) -> None:
    pdp.reply({"decision": value})
    with pytest.raises(ProtocolError, match="decision"):
        client.evaluate(ALICE, READ, DOC)


def test_a_missing_decision_is_refused(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"context": {}})
    with pytest.raises(ProtocolError):
        client.evaluate(ALICE, READ, DOC)


def test_a_non_json_body_is_refused(client: Client, pdp: FakePDP) -> None:
    pdp.reply(b"<html>ok</html>")
    with pytest.raises(ProtocolError, match="not JSON"):
        client.evaluate(ALICE, READ, DOC)


def test_omega_error_body_becomes_pdp_error(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"error": "subject.type is required"}, status=400)
    with pytest.raises(PDPError) as caught:
        client.evaluate(ALICE, READ, DOC, request_id="r1")
    assert caught.value.status_code == 400
    assert caught.value.message == "subject.type is required"
    assert caught.value.request_id == "r1"


def test_plain_text_error_body_is_kept(client: Client, pdp: FakePDP) -> None:
    pdp.reply(b"Unauthorized\n", status=401)
    with pytest.raises(PDPError) as caught:
        client.evaluate(ALICE, READ, DOC)
    assert caught.value.message == "Unauthorized"


def test_retry_after_is_reported(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"error": "not leader"}, status=503, headers={"Retry-After": "1"})
    with pytest.raises(PDPError) as caught:
        client.evaluate(ALICE, READ, DOC)
    assert caught.value.retry_after_s == 1.0


def test_connection_failure_is_a_transport_error() -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    client = Client(BASE, http_client=httpx.Client(transport=httpx.MockTransport(fail)))
    with pytest.raises(TransportError) as caught:
        client.evaluate(ALICE, READ, DOC)
    assert isinstance(caught.value.__cause__, httpx.ConnectError)


def test_batch_sends_defaults_and_semantic(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"evaluations": [{"decision": True}, {"decision": False}]})
    result = client.evaluate_many(
        [Evaluation(resource=DOC), Evaluation(resource=Resource("doc", "b"), context={"x": 1})],
        subject=ALICE,
        action=READ,
        semantic=EvaluationsSemantic.EXECUTE_ALL,
    )
    assert str(pdp.requests[0].url) == f"{BASE}/access/v1/evaluations"
    assert pdp.body() == {
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "read"},
        "evaluations": [
            {"resource": {"type": "doc", "id": "a"}},
            {"resource": {"type": "doc", "id": "b"}, "context": {"x": 1}},
        ],
        "options": {"evaluations_semantic": "execute_all"},
    }
    assert [d.decision for d in result] == [True, False]
    assert len(result) == 2
    assert result[1].decision is False
    assert result.request_id == pdp.requests[0].headers["X-Request-ID"]


def test_batch_without_semantic_sends_no_options(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"evaluations": [{"decision": True}]})
    client.evaluate_many([Evaluation(ALICE, READ, DOC)])
    assert "options" not in pdp.body()


def test_batch_rejects_an_entry_with_no_subject_anywhere(client: Client) -> None:
    with pytest.raises(ValueError, match="no subject"):
        client.evaluate_many([Evaluation(action=READ, resource=DOC)])


def test_batch_rejects_an_empty_list(client: Client) -> None:
    with pytest.raises(ValueError, match="empty"):
        client.evaluate_many([], subject=ALICE, action=READ, resource=DOC)


def test_execute_all_with_a_missing_decision_is_refused(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"evaluations": [{"decision": True}]})
    with pytest.raises(ProtocolError, match="execute_all"):
        client.evaluate_many([Evaluation(resource=DOC)] * 2, subject=ALICE, action=READ)


def test_deny_on_first_deny_may_stop_at_the_deny(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"evaluations": [{"decision": True}, {"decision": False}]})
    result = client.evaluate_many(
        [Evaluation(resource=DOC)] * 3,
        subject=ALICE,
        action=READ,
        semantic=EvaluationsSemantic.DENY_ON_FIRST_DENY,
    )
    assert [d.decision for d in result] == [True, False]


def test_deny_on_first_deny_continuing_past_a_deny_is_refused(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"evaluations": [{"decision": False}, {"decision": True}]})
    with pytest.raises(ProtocolError, match="continued past"):
        client.evaluate_many(
            [Evaluation(resource=DOC)] * 3,
            subject=ALICE,
            action=READ,
            semantic=EvaluationsSemantic.DENY_ON_FIRST_DENY,
        )


def test_short_circuit_that_stops_on_a_permit_is_refused(client: Client, pdp: FakePDP) -> None:
    # deny_on_first_deny may only stop early on a deny.
    pdp.reply({"evaluations": [{"decision": True}]})
    with pytest.raises(ProtocolError, match="stopping decision"):
        client.evaluate_many(
            [Evaluation(resource=DOC)] * 2,
            subject=ALICE,
            action=READ,
            semantic=EvaluationsSemantic.DENY_ON_FIRST_DENY,
        )


def test_permit_on_first_permit_stops_at_the_permit(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"evaluations": [{"decision": False}, {"decision": True}]})
    result = client.evaluate_many(
        [Evaluation(resource=DOC)] * 4,
        subject=ALICE,
        action=READ,
        semantic=EvaluationsSemantic.PERMIT_ON_FIRST_PERMIT,
    )
    assert [d.decision for d in result] == [False, True]


def test_more_decisions_than_evaluations_is_refused(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"evaluations": [{"decision": True}] * 2})
    with pytest.raises(ProtocolError, match="2 decisions for 1"):
        client.evaluate_many([Evaluation(ALICE, READ, DOC)])


def test_subject_search_pattern_omits_the_id(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"results": [{"type": "user", "id": "bob"}], "page": {"next_token": ""}})
    result = client.search_subjects(READ, DOC, subject_type="user", page=Page(limit=5))
    assert str(pdp.requests[0].url) == f"{BASE}/access/v1/search/subject"
    assert pdp.body() == {
        "subject": {"type": "user"},
        "action": {"name": "read"},
        "resource": {"type": "doc", "id": "a"},
        "page": {"limit": 5},
    }
    assert result.results == (Subject("user", "bob"),)
    assert result.next_token == ""


def test_subject_search_with_candidates_uses_the_omega_extension(
    client: Client, pdp: FakePDP
) -> None:
    pdp.reply({"results": []})
    client.search_subjects(READ, DOC, candidates=[ALICE, Subject("user", "bob")])
    body = pdp.body()
    assert "subject" not in body
    assert body["subjects"] == [{"type": "user", "id": "alice"}, {"type": "user", "id": "bob"}]


@pytest.mark.parametrize(
    "kwargs", [{}, {"subject_type": "user", "candidates": [ALICE]}, {"candidates": []}]
)
def test_subject_search_needs_exactly_one_search_space(
    client: Client, kwargs: dict[str, object]
) -> None:
    with pytest.raises(ValueError, match=r"subject_type|empty"):
        client.search_subjects(READ, DOC, **kwargs)  # type: ignore[arg-type]


def test_search_results_of_another_type_are_refused(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"results": [{"type": "group", "id": "eng"}]})
    with pytest.raises(ProtocolError, match="type is not 'user'"):
        client.search_subjects(READ, DOC, subject_type="user")


def test_page_without_next_token_is_refused(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"results": [], "page": {"count": 0}})
    with pytest.raises(ProtocolError, match="next_token"):
        client.search_resources(ALICE, READ, resource_type="doc")


def test_resource_search_body(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"results": [{"type": "doc", "id": "a"}], "page": {"next_token": "", "count": 1}})
    result = client.search_resources(ALICE, READ, resource_type="doc")
    assert pdp.body() == {
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "read"},
        "resource": {"type": "doc"},
    }
    assert result.page is not None
    assert result.page.count == 1


def test_action_search_carries_no_action_key(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"results": [{"name": "read"}], "page": {"next_token": ""}})
    result = client.search_actions(ALICE, DOC)
    assert pdp.body() == {
        "subject": {"type": "user", "id": "alice"},
        "resource": {"type": "doc", "id": "a"},
    }
    assert result.results == (READ,)


def test_iter_follows_tokens_through_an_empty_page(client: Client, pdp: FakePDP) -> None:
    # omega pages the search space, so a middle page can be empty.
    pdp.reply({"results": [{"type": "doc", "id": "a"}], "page": {"next_token": "t1"}})
    pdp.reply({"results": [], "page": {"next_token": "t2"}})
    pdp.reply({"results": [{"type": "doc", "id": "c"}], "page": {"next_token": ""}})
    found = list(client.iter_resources(ALICE, READ, resource_type="doc", limit=1))
    assert [r.id for r in found] == ["a", "c"]
    pages = [pdp.body(i).get("page") for i in range(3)]
    assert pages == [{"limit": 1}, {"token": "t1", "limit": 1}, {"token": "t2", "limit": 1}]


def test_iter_stops_on_a_repeated_token(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"results": [], "page": {"next_token": "same"}})
    pdp.reply({"results": [], "page": {"next_token": "same"}})
    with pytest.raises(ProtocolError, match="already returned"):
        list(client.iter_actions(ALICE, DOC))


def test_iter_stops_at_pages_max(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"results": [], "page": {"next_token": "t1"}})
    pdp.reply({"results": [], "page": {"next_token": "t2"}})
    with pytest.raises(ProtocolError, match="more than 2 pages"):
        list(client.iter_actions(ALICE, DOC, pages_max=2))


def test_negative_page_limit_is_rejected(client: Client) -> None:
    with pytest.raises(ValueError, match="non-negative"):
        client.search_actions(ALICE, DOC, page=Page(limit=-1))


def test_unadvertised_endpoint_is_not_called(pdp: FakePDP) -> None:
    metadata = PDPMetadata(
        policy_decision_point=BASE, access_evaluation_endpoint=f"{BASE}/access/v1/evaluation"
    )
    client = Client(
        metadata=metadata, http_client=httpx.Client(transport=httpx.MockTransport(pdp.handle))
    )
    with pytest.raises(EndpointNotSupportedError, match="search_action_endpoint"):
        client.search_actions(ALICE, DOC)
    assert pdp.requests == []


def test_client_needs_exactly_one_of_base_url_and_metadata() -> None:
    with pytest.raises(ValueError, match="exactly one"):
        Client()


def test_duplicate_decision_member_is_refused(client: Client, pdp: FakePDP) -> None:
    # Last-wins parsing would read this as an allow (§11.5, I-JSON).
    pdp.reply(b'{"decision": false, "decision": true}')
    with pytest.raises(ProtocolError, match="duplicate member 'decision'"):
        client.evaluate(ALICE, READ, DOC)


def test_duplicate_member_in_a_nested_object_is_refused(client: Client, pdp: FakePDP) -> None:
    pdp.reply(b'{"evaluations": [{"decision": true, "decision": false}]}')
    with pytest.raises(ProtocolError, match="duplicate"):
        client.evaluate_many([Evaluation(ALICE, READ, DOC)])


def test_deeply_nested_body_is_a_protocol_error(client: Client, pdp: FakePDP) -> None:
    # Python <= 3.13 raises RecursionError while parsing this; 3.14 parses
    # it. Either way it must end as a ProtocolError, never escape.
    pdp.reply(b"[" * 100_000 + b"]" * 100_000)
    with pytest.raises(ProtocolError):
        client.evaluate(ALICE, READ, DOC)


def test_a_batch_has_no_truth_value(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"evaluations": [{"decision": True}, {"decision": False}]})
    result = client.evaluate_many([Evaluation(resource=DOC)] * 2, subject=ALICE, action=READ)
    with pytest.raises(TypeError):
        bool(result)
    assert result.all_permitted is False


def test_all_permitted_needs_every_entry(client: Client, pdp: FakePDP) -> None:
    pdp.reply({"evaluations": [{"decision": True}, {"decision": True}]})
    pdp.reply({"evaluations": [{"decision": True}]})
    full = client.evaluate_many([Evaluation(resource=DOC)] * 2, subject=ALICE, action=READ)
    assert full.all_permitted is True
    # permit_on_first_permit stopped after one of three: not all were decided.
    partial = client.evaluate_many(
        [Evaluation(resource=DOC)] * 3,
        subject=ALICE,
        action=READ,
        semantic=EvaluationsSemantic.PERMIT_ON_FIRST_PERMIT,
    )
    assert partial.complete is False
    assert partial.all_permitted is False


def test_iter_rejects_limit_zero(client: Client) -> None:
    with pytest.raises(ValueError, match="at least 1"):
        list(client.iter_actions(ALICE, DOC, limit=0))


def test_candidate_search_result_outside_the_candidates_is_refused(
    client: Client, pdp: FakePDP
) -> None:
    pdp.reply({"results": [{"type": "user", "id": "mallory"}]})
    with pytest.raises(ProtocolError, match="not one of the candidates"):
        client.search_subjects(READ, DOC, candidates=[ALICE])


def test_action_search_result_outside_the_candidates_is_refused(
    client: Client, pdp: FakePDP
) -> None:
    pdp.reply({"results": [{"name": "delete"}]})
    with pytest.raises(ProtocolError, match="not one of the candidates"):
        client.search_actions(ALICE, DOC, candidates=[READ])
