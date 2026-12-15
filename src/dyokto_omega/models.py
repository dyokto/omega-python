"""The AuthZEN 1.0 information model and its JSON encoding.

Section numbers refer to the OpenID AuthZEN Authorization API 1.0 Final
Specification (2026-01-12):
https://openid.net/specs/authorization-api-1_0-final.html

Decoding is strict. A response field of the wrong JSON type raises
:class:`~dyokto_omega.errors.ProtocolError` instead of being coerced, so a
malformed answer can never read as an allow.
"""

from __future__ import annotations

import enum
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Generic, TypeVar
from urllib.parse import urlsplit

from .errors import ProtocolError

#: A JSON object as decoded by :mod:`json`.
JSONObject = Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class Subject:
    """A user or machine principal (§5.1)."""

    type: str
    id: str
    properties: JSONObject | None = None

    def to_json(self) -> dict[str, Any]:
        return _entity_json(self.type, self.id, self.properties)


@dataclass(frozen=True, slots=True)
class Resource:
    """The target of an access request (§5.2)."""

    type: str
    id: str
    properties: JSONObject | None = None

    def to_json(self) -> dict[str, Any]:
        return _entity_json(self.type, self.id, self.properties)


@dataclass(frozen=True, slots=True)
class Action:
    """The type of access requested (§5.3).

    omega's schema for an action is ``{name}`` only and rejects
    ``properties`` with 400; other PDPs accept them.
    """

    name: str
    properties: JSONObject | None = None

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name}
        if self.properties is not None:
            out["properties"] = dict(self.properties)
        return out


@dataclass(frozen=True, slots=True)
class Evaluation:
    """One entry of an Access Evaluations request (§7.1).

    A field left as ``None`` inherits the request's top-level default
    (§7.1.1).
    """

    subject: Subject | None = None
    action: Action | None = None
    resource: Resource | None = None
    context: JSONObject | None = None

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.subject is not None:
            out["subject"] = self.subject.to_json()
        if self.action is not None:
            out["action"] = self.action.to_json()
        if self.resource is not None:
            out["resource"] = self.resource.to_json()
        if self.context is not None:
            out["context"] = dict(self.context)
        return out


class EvaluationsSemantic(str, enum.Enum):
    """``options.evaluations_semantic`` values (§7.1.2.1)."""

    EXECUTE_ALL = "execute_all"
    DENY_ON_FIRST_DENY = "deny_on_first_deny"
    PERMIT_ON_FIRST_PERMIT = "permit_on_first_permit"


@dataclass(frozen=True, slots=True)
class Decision:
    """The result of one evaluation (§5.5, §6.2).

    ``bool(decision)`` is the decision itself, so ``if client.evaluate(...)``
    does what it reads as. ``context`` is PDP-defined; omega puts the ids
    of the deciding policies in ``context["reasons"]``.
    """

    decision: bool
    context: JSONObject | None = None
    #: The ``X-Request-ID`` the PDP echoed. ``None`` on the entries of a
    #: batch, whose id is on :class:`Evaluations`.
    request_id: str | None = None

    def __bool__(self) -> bool:
        return self.decision


@dataclass(frozen=True, slots=True)
class Evaluations:
    """The result of an Access Evaluations request (§7.2), in request order.

    Under a short-circuit semantic it is shorter than the request and ends
    with the decision that stopped evaluation.
    """

    decisions: tuple[Decision, ...]
    request_id: str
    #: False when a short-circuit semantic stopped before the last entry.
    complete: bool = True

    def __len__(self) -> int:
        return len(self.decisions)

    def __bool__(self) -> bool:
        # Without this, a non-empty batch is truthy even when it holds a
        # deny. Say which question is meant: all_permitted, or per entry.
        raise TypeError("Evaluations has no truth value; use all_permitted or index it")

    @property
    def all_permitted(self) -> bool:
        """True only if the batch was fully evaluated and every decision is a permit."""
        return bool(self.decisions) and self.complete and all(d.decision for d in self.decisions)

    def __iter__(self) -> Iterator[Decision]:
        return iter(self.decisions)

    def __getitem__(self, index: int) -> Decision:
        return self.decisions[index]


@dataclass(frozen=True, slots=True)
class Page:
    """The ``page`` object of a Search request (§8.2.1).

    ``token`` is the ``next_token`` of the previous response. Every other
    field of a follow-up request must equal the first request's (§8.2).
    """

    token: str | None = None
    limit: int | None = None

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.token is not None:
            out["token"] = self.token
        if self.limit is not None:
            if self.limit < 0:
                raise ValueError("page limit must be non-negative (AuthZEN 1.0 §8.2.1)")
            out["limit"] = self.limit
        return out


@dataclass(frozen=True, slots=True)
class PageInfo:
    """The ``page`` object of a Search response (§8.2.2).

    An empty ``next_token`` marks the last page. omega pages over the
    search space rather than the matches, so a page can hold fewer results
    than its limit, or none, while later pages still hold some.
    """

    next_token: str
    count: int | None = None
    total: int | None = None
    properties: JSONObject | None = None


T = TypeVar("T", Subject, Resource, Action)


@dataclass(frozen=True, slots=True)
class SearchResult(Generic[T]):
    """One page of a Search response (§8.3)."""

    results: tuple[T, ...]
    page: PageInfo | None
    context: JSONObject | None
    request_id: str

    @property
    def next_token(self) -> str:
        """The token for the next page, or ``""`` when there is none."""
        if self.page is None:
            return ""
        return self.page.next_token


@dataclass(frozen=True, slots=True)
class PDPMetadata:
    """Policy Decision Point metadata (§9.1).

    An endpoint the PDP does not advertise is ``None``; §9.1.1 says its
    absence means the PDP does not serve that API.
    """

    policy_decision_point: str
    access_evaluation_endpoint: str | None = None
    access_evaluations_endpoint: str | None = None
    search_subject_endpoint: str | None = None
    search_resource_endpoint: str | None = None
    search_action_endpoint: str | None = None
    capabilities: tuple[str, ...] = ()


def _entity_json(type_: str, id_: str, properties: JSONObject | None) -> dict[str, Any]:
    out: dict[str, Any] = {"type": type_, "id": id_}
    if properties is not None:
        out["properties"] = dict(properties)
    return out


# Decoding. Each function takes a value straight out of json.loads.


def expect_object(value: object, where: str) -> JSONObject:
    if not isinstance(value, dict):
        raise ProtocolError(f"{where}: expected a JSON object, got {type(value).__name__}")
    return value


def _expect_str(obj: JSONObject, key: str, where: str) -> str:
    value = obj.get(key)
    if not isinstance(value, str):
        raise ProtocolError(f"{where}.{key}: expected a string")
    return value


def _optional_object(obj: JSONObject, key: str, where: str) -> JSONObject | None:
    if key not in obj:
        return None
    return expect_object(obj[key], f"{where}.{key}")


def _optional_count(obj: JSONObject, key: str, where: str) -> int | None:
    if key not in obj:
        return None
    value = obj[key]
    # bool is an int subclass in Python; JSON true is not a count.
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ProtocolError(f"{where}.{key}: expected a non-negative integer")
    return value


def _expect_list(obj: JSONObject, key: str, where: str) -> list[Any]:
    value = obj.get(key)
    if not isinstance(value, list):
        raise ProtocolError(f"{where}.{key}: expected an array")
    return value


def decode_decision(value: object, where: str, request_id: str | None) -> Decision:
    obj = expect_object(value, where)
    decision = obj.get("decision")
    if not isinstance(decision, bool):
        raise ProtocolError(f"{where}.decision: expected a boolean")
    context = _optional_object(obj, "context", where)
    return Decision(decision=decision, context=context, request_id=request_id)


def decode_evaluations(
    value: object,
    *,
    requested: int,
    semantic: EvaluationsSemantic,
    request_id: str,
) -> Evaluations:
    obj = expect_object(value, "response")
    items = _expect_list(obj, "evaluations", "response")
    decisions = tuple(
        decode_decision(item, f"response.evaluations[{index}]", None)
        for index, item in enumerate(items)
    )
    _check_semantic(decisions, requested, semantic)
    return Evaluations(
        decisions=decisions, request_id=request_id, complete=len(decisions) == requested
    )


def _check_semantic(
    decisions: Sequence[Decision], requested: int, semantic: EvaluationsSemantic
) -> None:
    """Reject a batch response that the requested semantic cannot produce (§7.1.2.1)."""
    count = len(decisions)
    if count > requested:
        raise ProtocolError(f"batch: {count} decisions for {requested} evaluations")
    if semantic is EvaluationsSemantic.EXECUTE_ALL:
        if count != requested:
            raise ProtocolError(f"batch: execute_all returned {count} of {requested} decisions")
        return
    if count == 0:
        raise ProtocolError("batch: a short-circuit semantic returned no decisions")
    # The entry that stops the batch is a deny under deny_on_first_deny and
    # a permit under permit_on_first_permit; every entry before it is the
    # opposite, or evaluation would have stopped earlier.
    stop = semantic is EvaluationsSemantic.PERMIT_ON_FIRST_PERMIT
    for index, decision in enumerate(decisions[:-1]):
        if decision.decision is stop:
            raise ProtocolError(f"batch: {semantic.value} continued past entry {index}")
    if count < requested and decisions[-1].decision is not stop:
        raise ProtocolError(f"batch: {semantic.value} stopped without a stopping decision")


def decode_subject(value: object, where: str) -> Subject:
    obj = expect_object(value, where)
    return Subject(
        type=_expect_str(obj, "type", where),
        id=_expect_str(obj, "id", where),
        properties=_optional_object(obj, "properties", where),
    )


def decode_resource(value: object, where: str) -> Resource:
    obj = expect_object(value, where)
    return Resource(
        type=_expect_str(obj, "type", where),
        id=_expect_str(obj, "id", where),
        properties=_optional_object(obj, "properties", where),
    )


def decode_action(value: object, where: str) -> Action:
    obj = expect_object(value, where)
    return Action(
        name=_expect_str(obj, "name", where),
        properties=_optional_object(obj, "properties", where),
    )


def decode_page_info(obj: JSONObject) -> PageInfo | None:
    page = _optional_object(obj, "page", "response")
    if page is None:
        return None
    # §8.2.2: next_token is REQUIRED. Treating a missing one as "last page"
    # would silently drop results from a PDP that meant something else.
    return PageInfo(
        next_token=_expect_str(page, "next_token", "response.page"),
        count=_optional_count(page, "count", "response.page"),
        total=_optional_count(page, "total", "response.page"),
        properties=_optional_object(page, "properties", "response.page"),
    )


def decode_metadata(value: object) -> PDPMetadata:
    obj = expect_object(value, "metadata")
    if "signed_metadata" in obj:
        # §9.2.3: signed metadata MUST be validated. This client cannot,
        # so it refuses the document rather than use unverified values.
        raise ProtocolError("metadata: signed_metadata is not supported by this client")

    def endpoint(key: str) -> str | None:
        if key not in obj:
            return None
        url = _expect_str(obj, key, "metadata")
        parts = urlsplit(url)
        # §10.1: the API is bound to HTTPS. An http endpoint advertised by
        # https metadata would send requests and trust answers in cleartext.
        if parts.scheme != "https" or not parts.netloc:
            raise ProtocolError(f"metadata.{key}: {url!r} is not an absolute https URL")
        return url

    if "access_evaluation_endpoint" not in obj:
        # §9.1.1: REQUIRED.
        raise ProtocolError("metadata: access_evaluation_endpoint is missing")

    capabilities: tuple[str, ...] = ()
    if "capabilities" in obj:
        raw = _expect_list(obj, "capabilities", "metadata")
        if not all(isinstance(item, str) for item in raw):
            raise ProtocolError("metadata.capabilities: expected an array of strings")
        capabilities = tuple(raw)
    return PDPMetadata(
        policy_decision_point=_expect_str(obj, "policy_decision_point", "metadata"),
        access_evaluation_endpoint=endpoint("access_evaluation_endpoint"),
        access_evaluations_endpoint=endpoint("access_evaluations_endpoint"),
        search_subject_endpoint=endpoint("search_subject_endpoint"),
        search_resource_endpoint=endpoint("search_resource_endpoint"),
        search_action_endpoint=endpoint("search_action_endpoint"),
        capabilities=capabilities,
    )
