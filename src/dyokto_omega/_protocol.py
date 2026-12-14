"""Request building and response checking shared by the sync and async clients.

Neither client does I/O here: a :class:`Call` describes one HTTP request and
knows how to turn the response into a result, so the two clients differ only
in how they send it.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Generic, TypeVar
from urllib.parse import urlsplit, urlunsplit

import httpx

from .errors import EndpointNotSupportedError, PDPError, ProtocolError
from .models import (
    Action,
    Decision,
    Evaluation,
    Evaluations,
    EvaluationsSemantic,
    JSONObject,
    Page,
    PDPMetadata,
    Resource,
    SearchResult,
    Subject,
    decode_action,
    decode_decision,
    decode_evaluations,
    decode_metadata,
    decode_page_info,
    decode_resource,
    decode_subject,
    expect_object,
)

#: AuthZEN 1.0 §10.1.3 request identifier header.
REQUEST_ID_HEADER = "X-Request-ID"
#: AuthZEN 1.0 §9.2 well-known URI suffix.
WELL_KNOWN_PATH = "/.well-known/authzen-configuration"

R = TypeVar("R")
E = TypeVar("E", Subject, Resource, Action)


@dataclass(frozen=True, slots=True)
class Endpoints:
    """Absolute URLs of the AuthZEN endpoints; ``None`` when not served."""

    evaluation: str | None
    evaluations: str | None
    search_subject: str | None
    search_resource: str | None
    search_action: str | None

    @classmethod
    def from_base_url(cls, base_url: str) -> Endpoints:
        """The §6-§8 default paths under ``base_url``, as omega serves them."""
        base = base_url.rstrip("/")
        return cls(
            evaluation=f"{base}/access/v1/evaluation",
            evaluations=f"{base}/access/v1/evaluations",
            search_subject=f"{base}/access/v1/search/subject",
            search_resource=f"{base}/access/v1/search/resource",
            search_action=f"{base}/access/v1/search/action",
        )

    @classmethod
    def from_metadata(cls, metadata: PDPMetadata) -> Endpoints:
        return cls(
            evaluation=metadata.access_evaluation_endpoint,
            evaluations=metadata.access_evaluations_endpoint,
            search_subject=metadata.search_subject_endpoint,
            search_resource=metadata.search_resource_endpoint,
            search_action=metadata.search_action_endpoint,
        )


@dataclass(frozen=True, slots=True)
class Call(Generic[R]):
    """One request and the function that checks and decodes its response."""

    method: str
    url: str
    body: dict[str, Any] | None
    request_id: str | None
    decode: Callable[[object, str], R]

    def headers(self) -> dict[str, str]:
        out = {"Accept": "application/json"}
        if self.body is not None:
            out["Content-Type"] = "application/json"
        if self.request_id is not None:
            out[REQUEST_ID_HEADER] = self.request_id
        return out

    def content(self) -> bytes | None:
        if self.body is None:
            return None
        return json.dumps(self.body, separators=(",", ":")).encode()

    def finish(self, response: httpx.Response) -> R:
        echoed = response.headers.get(REQUEST_ID_HEADER)
        if response.status_code != 200:
            raise _pdp_error(response, echoed)
        if self.request_id is not None and echoed != self.request_id:
            # §10.1.3: the PDP MUST return the PEP's identifier unchanged.
            raise ProtocolError(
                f"{REQUEST_ID_HEADER}: sent {self.request_id!r}, got {echoed!r} back"
            )
        try:
            payload = json.loads(response.content)
        except ValueError as err:
            raise ProtocolError(f"response is not JSON: {err}") from err
        return self.decode(payload, self.request_id or "")


def _pdp_error(response: httpx.Response, request_id: str | None) -> PDPError:
    # §10.1.2 specifies "an error message string" as the body; omega wraps
    # it as {"error": "..."}. Accept both.
    message = response.text.strip()
    try:
        payload = json.loads(response.content)
    except ValueError:
        payload = None
    if isinstance(payload, dict) and isinstance(payload.get("error"), str):
        message = payload["error"]
    return PDPError(
        response.status_code,
        message,
        request_id=request_id,
        retry_after_s=_retry_after(response),
    )


def _retry_after(response: httpx.Response) -> float | None:
    value = response.headers.get("Retry-After")
    if value is None:
        return None
    try:
        return float(value)
    except ValueError:
        # An HTTP-date is legal but omega never sends one.
        return None


def new_request_id() -> str:
    return str(uuid.uuid4())


def _require(url: str | None, name: str) -> str:
    if url is None:
        raise EndpointNotSupportedError(f"the PDP does not advertise {name}")
    return url


def _context(body: dict[str, Any], context: JSONObject | None) -> None:
    if context is not None:
        body["context"] = dict(context)


def _page(body: dict[str, Any], page: Page | None) -> None:
    if page is not None:
        body["page"] = page.to_json()


def evaluation_call(
    endpoints: Endpoints,
    subject: Subject,
    action: Action,
    resource: Resource,
    context: JSONObject | None,
    request_id: str,
) -> Call[Decision]:
    """§6.1 Access Evaluation."""
    body: dict[str, Any] = {
        "subject": subject.to_json(),
        "action": action.to_json(),
        "resource": resource.to_json(),
    }
    _context(body, context)
    return Call(
        "POST",
        _require(endpoints.evaluation, "access_evaluation_endpoint"),
        body,
        request_id,
        lambda payload, rid: decode_decision(payload, "response", rid),
    )


def evaluations_call(
    endpoints: Endpoints,
    evaluations: Sequence[Evaluation],
    *,
    subject: Subject | None,
    action: Action | None,
    resource: Resource | None,
    context: JSONObject | None,
    semantic: EvaluationsSemantic | None,
    request_id: str,
) -> Call[Evaluations]:
    """§7.1 Access Evaluations, with top-level defaults (§7.1.1)."""
    if not evaluations:
        # §7.1 turns an empty array into a single evaluation with a single
        # response shape. Use evaluate() for that.
        raise ValueError("evaluations must not be empty")
    for index, entry in enumerate(evaluations):
        # §7.1.1: a key an entry omits MUST be provided at the top level.
        if entry.subject is None and subject is None:
            raise ValueError(f"evaluations[{index}] has no subject and there is no default")
        if entry.action is None and action is None:
            raise ValueError(f"evaluations[{index}] has no action and there is no default")
        if entry.resource is None and resource is None:
            raise ValueError(f"evaluations[{index}] has no resource and there is no default")
    body: dict[str, Any] = {"evaluations": [entry.to_json() for entry in evaluations]}
    if subject is not None:
        body["subject"] = subject.to_json()
    if action is not None:
        body["action"] = action.to_json()
    if resource is not None:
        body["resource"] = resource.to_json()
    _context(body, context)
    if semantic is not None:
        body["options"] = {"evaluations_semantic": semantic.value}
    effective = semantic or EvaluationsSemantic.EXECUTE_ALL
    requested = len(evaluations)
    return Call(
        "POST",
        _require(endpoints.evaluations, "access_evaluations_endpoint"),
        body,
        request_id,
        lambda payload, rid: decode_evaluations(
            payload, requested=requested, semantic=effective, request_id=rid
        ),
    )


def _search_decoder(
    decode_one: Callable[[object, str], E],
    expected_type: str | None,
) -> Callable[[object, str], SearchResult[E]]:
    def decode(payload: object, request_id: str) -> SearchResult[E]:
        obj = expect_object(payload, "response")
        raw = obj.get("results")
        if not isinstance(raw, list):
            raise ProtocolError("response.results: expected an array")
        results = tuple(decode_one(item, f"response.results[{i}]") for i, item in enumerate(raw))
        if expected_type is not None:
            for index, item in enumerate(results):
                # §8.3: results MUST contain only entities of the searched type.
                if getattr(item, "type", None) != expected_type:
                    raise ProtocolError(f"response.results[{index}]: type is not {expected_type!r}")
        context = obj.get("context")
        if context is not None:
            context = expect_object(context, "response.context")
        return SearchResult(
            results=results,
            page=decode_page_info(obj),
            context=context,
            request_id=request_id,
        )

    return decode


def subject_search_call(
    endpoints: Endpoints,
    *,
    subject_type: str | None,
    candidates: Sequence[Subject] | None,
    action: Action,
    resource: Resource,
    context: JSONObject | None,
    page: Page | None,
    request_id: str,
) -> Call[SearchResult[Subject]]:
    """§8.4 Subject Search."""
    body: dict[str, Any] = {"action": action.to_json(), "resource": resource.to_json()}
    _search_space(body, "subject", "subjects", subject_type, candidates)
    _context(body, context)
    _page(body, page)
    return Call(
        "POST",
        _require(endpoints.search_subject, "search_subject_endpoint"),
        body,
        request_id,
        _search_decoder(decode_subject, subject_type),
    )


def resource_search_call(
    endpoints: Endpoints,
    *,
    subject: Subject,
    action: Action,
    resource_type: str | None,
    candidates: Sequence[Resource] | None,
    context: JSONObject | None,
    page: Page | None,
    request_id: str,
) -> Call[SearchResult[Resource]]:
    """§8.5 Resource Search."""
    body: dict[str, Any] = {"subject": subject.to_json(), "action": action.to_json()}
    _search_space(body, "resource", "resources", resource_type, candidates)
    _context(body, context)
    _page(body, page)
    return Call(
        "POST",
        _require(endpoints.search_resource, "search_resource_endpoint"),
        body,
        request_id,
        _search_decoder(decode_resource, resource_type),
    )


def action_search_call(
    endpoints: Endpoints,
    *,
    subject: Subject,
    resource: Resource,
    candidates: Sequence[Action] | None,
    context: JSONObject | None,
    page: Page | None,
    request_id: str,
) -> Call[SearchResult[Action]]:
    """§8.6 Action Search. The spec request carries no ``action`` key (§8.6.1)."""
    body: dict[str, Any] = {"subject": subject.to_json(), "resource": resource.to_json()}
    if candidates is not None:
        if not candidates:
            raise ValueError("candidates must not be empty; pass None to search the PDP's set")
        body["actions"] = [candidate.to_json() for candidate in candidates]
    _context(body, context)
    _page(body, page)
    return Call(
        "POST",
        _require(endpoints.search_action, "search_action_endpoint"),
        body,
        request_id,
        _search_decoder(decode_action, None),
    )


def _search_space(
    body: dict[str, Any],
    pattern_key: str,
    candidates_key: str,
    entity_type: str | None,
    candidates: Sequence[Subject] | Sequence[Resource] | None,
) -> None:
    """Name the search space: the §8.4.1/§8.5.1 type pattern or an explicit list.

    The candidate list is an omega extension (``subjects`` / ``resources``);
    omega accepts the spec's pattern only with ``--authzen-search-entity-store``.
    """
    if (entity_type is None) == (candidates is None):
        raise ValueError(f"pass exactly one of {pattern_key}_type and candidates")
    if entity_type is not None:
        # §8.4.1: the id SHOULD be omitted.
        body[pattern_key] = {"type": entity_type}
        return
    assert candidates is not None
    if not candidates:
        raise ValueError("candidates must not be empty")
    body[candidates_key] = [candidate.to_json() for candidate in candidates]


def metadata_url(pdp: str) -> str:
    """Insert the well-known suffix between host and path (§9.2, RFC 8615)."""
    parts = urlsplit(pdp)
    if parts.scheme != "https":
        raise ValueError("the PDP identifier must be an https URL (AuthZEN 1.0 §9.1)")
    if parts.query or parts.fragment:
        raise ValueError("the PDP identifier must not have a query or fragment")
    path = WELL_KNOWN_PATH + parts.path.rstrip("/")
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def metadata_call(pdp: str) -> Call[PDPMetadata]:
    def decode(payload: object, _request_id: str) -> PDPMetadata:
        metadata = decode_metadata(payload)
        # §9.2.3: the advertised identifier MUST equal the one the URL was
        # built from, or nothing in the document may be used.
        if metadata.policy_decision_point != pdp:
            raise ProtocolError(
                f"metadata: policy_decision_point is {metadata.policy_decision_point!r}, "
                f"expected {pdp!r}"
            )
        return metadata

    return Call("GET", metadata_url(pdp), None, None, decode)
