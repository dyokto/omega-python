"""Sync and async AuthZEN 1.0 clients for omega's ``/access/v1/*`` endpoints."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Sequence
from types import TracebackType
from typing import TypeVar

import httpx

from . import _protocol as protocol
from .errors import ProtocolError, TransportError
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
)

#: Default per-request timeout, in seconds.
TIMEOUT_S_DEFAULT = 10.0
#: Upper bound on the pages one ``iter_*`` call follows. omega evaluates at
#: most 100 candidates per page, so this covers a search space of 100,000.
PAGES_MAX_DEFAULT = 1000

R = TypeVar("R")
E = TypeVar("E", Subject, Resource, Action)
_Client = TypeVar("_Client", bound="Client")
_AsyncClient = TypeVar("_AsyncClient", bound="AsyncClient")


def _endpoints(base_url: str | None, metadata: PDPMetadata | None) -> protocol.Endpoints:
    if (base_url is None) == (metadata is None):
        raise ValueError("pass exactly one of base_url and metadata")
    if metadata is not None:
        return protocol.Endpoints.from_metadata(metadata)
    assert base_url is not None
    return protocol.Endpoints.from_base_url(base_url)


def _next_page(result: SearchResult[E], page: Page, seen: set[str], pages_max: int) -> Page | None:
    """The page that follows ``result``, or ``None`` after the last one (§8.2)."""
    token = result.next_token
    if token == "":
        return None
    if token in seen:
        raise ProtocolError("search: the PDP returned a next_token it already returned")
    if len(seen) + 1 >= pages_max:
        raise ProtocolError(f"search: more than {pages_max} pages")
    seen.add(token)
    # §8.2: every field except the token stays the same.
    return Page(token=token, limit=page.limit)


class Client:
    """A blocking AuthZEN 1.0 client.

    ``base_url`` is the PDP root, e.g. ``http://127.0.0.1:8080``; the
    endpoint paths are the ones §6-§8 define. Use :meth:`discover` to take
    them from the PDP's metadata instead.

    Pass ``http_client`` to control TLS, proxies, or connection limits, for
    example an ``httpx.Client`` built on
    :func:`dyokto_omega.spiffe.mtls_transport`. A client passed in is not
    closed by :meth:`close`.
    """

    def __init__(
        self,
        base_url: str | None = None,
        *,
        metadata: PDPMetadata | None = None,
        http_client: httpx.Client | None = None,
        timeout_s: float = TIMEOUT_S_DEFAULT,
    ) -> None:
        self._endpoints = _endpoints(base_url, metadata)
        self._owns_http = http_client is None
        self._http = http_client or httpx.Client(timeout=timeout_s)

    @classmethod
    def discover(
        cls: type[_Client],
        pdp: str,
        *,
        http_client: httpx.Client | None = None,
        timeout_s: float = TIMEOUT_S_DEFAULT,
    ) -> _Client:
        """Build a client from ``<pdp>/.well-known/authzen-configuration`` (§9.2).

        omega serves the document only when started with ``--issuer-url``.
        """
        http = http_client or httpx.Client(timeout=timeout_s)
        try:
            metadata = _send(http, protocol.metadata_call(pdp))
        except BaseException:
            if http_client is None:
                http.close()
            raise
        client = cls(metadata=metadata, http_client=http)
        client._owns_http = http_client is None
        return client

    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def __enter__(self: _Client) -> _Client:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def evaluate(
        self,
        subject: Subject,
        action: Action,
        resource: Resource,
        context: JSONObject | None = None,
        *,
        request_id: str | None = None,
    ) -> Decision:
        """Ask for one decision (§6). A deny is a :class:`Decision`, not an error."""
        call = protocol.evaluation_call(
            self._endpoints,
            subject,
            action,
            resource,
            context,
            request_id or protocol.new_request_id(),
        )
        return _send(self._http, call)

    def evaluate_many(
        self,
        evaluations: Sequence[Evaluation],
        *,
        subject: Subject | None = None,
        action: Action | None = None,
        resource: Resource | None = None,
        context: JSONObject | None = None,
        semantic: EvaluationsSemantic | None = None,
        request_id: str | None = None,
    ) -> Evaluations:
        """Ask for several decisions in one request (§7).

        ``subject``, ``action``, ``resource`` and ``context`` are defaults
        for entries that leave them out (§7.1.1). omega accepts at most 100
        entries per request.
        """
        call = protocol.evaluations_call(
            self._endpoints,
            evaluations,
            subject=subject,
            action=action,
            resource=resource,
            context=context,
            semantic=semantic,
            request_id=request_id or protocol.new_request_id(),
        )
        return _send(self._http, call)

    def search_subjects(
        self,
        action: Action,
        resource: Resource,
        *,
        subject_type: str | None = None,
        candidates: Sequence[Subject] | None = None,
        context: JSONObject | None = None,
        page: Page | None = None,
        request_id: str | None = None,
    ) -> SearchResult[Subject]:
        """One page of the subjects that may perform ``action`` on ``resource`` (§8.4).

        Name the search space with ``subject_type`` (the spec's pattern) or
        ``candidates`` (an omega extension), not both.
        """
        call = protocol.subject_search_call(
            self._endpoints,
            subject_type=subject_type,
            candidates=candidates,
            action=action,
            resource=resource,
            context=context,
            page=page,
            request_id=request_id or protocol.new_request_id(),
        )
        return _send(self._http, call)

    def search_resources(
        self,
        subject: Subject,
        action: Action,
        *,
        resource_type: str | None = None,
        candidates: Sequence[Resource] | None = None,
        context: JSONObject | None = None,
        page: Page | None = None,
        request_id: str | None = None,
    ) -> SearchResult[Resource]:
        """One page of the resources ``subject`` may act on with ``action`` (§8.5)."""
        call = protocol.resource_search_call(
            self._endpoints,
            subject=subject,
            action=action,
            resource_type=resource_type,
            candidates=candidates,
            context=context,
            page=page,
            request_id=request_id or protocol.new_request_id(),
        )
        return _send(self._http, call)

    def search_actions(
        self,
        subject: Subject,
        resource: Resource,
        *,
        candidates: Sequence[Action] | None = None,
        context: JSONObject | None = None,
        page: Page | None = None,
        request_id: str | None = None,
    ) -> SearchResult[Action]:
        """One page of the actions ``subject`` may perform on ``resource`` (§8.6)."""
        call = protocol.action_search_call(
            self._endpoints,
            subject=subject,
            resource=resource,
            candidates=candidates,
            context=context,
            page=page,
            request_id=request_id or protocol.new_request_id(),
        )
        return _send(self._http, call)

    def iter_subjects(
        self,
        action: Action,
        resource: Resource,
        *,
        subject_type: str | None = None,
        candidates: Sequence[Subject] | None = None,
        context: JSONObject | None = None,
        limit: int | None = None,
        pages_max: int = PAGES_MAX_DEFAULT,
    ) -> Iterator[Subject]:
        """Every matching subject, following ``next_token`` to the last page."""
        return _paginate(
            lambda page: self.search_subjects(
                action,
                resource,
                subject_type=subject_type,
                candidates=candidates,
                context=context,
                page=page,
            ),
            _first_page(limit),
            pages_max,
        )

    def iter_resources(
        self,
        subject: Subject,
        action: Action,
        *,
        resource_type: str | None = None,
        candidates: Sequence[Resource] | None = None,
        context: JSONObject | None = None,
        limit: int | None = None,
        pages_max: int = PAGES_MAX_DEFAULT,
    ) -> Iterator[Resource]:
        """Every matching resource, following ``next_token`` to the last page."""
        return _paginate(
            lambda page: self.search_resources(
                subject,
                action,
                resource_type=resource_type,
                candidates=candidates,
                context=context,
                page=page,
            ),
            _first_page(limit),
            pages_max,
        )

    def iter_actions(
        self,
        subject: Subject,
        resource: Resource,
        *,
        candidates: Sequence[Action] | None = None,
        context: JSONObject | None = None,
        limit: int | None = None,
        pages_max: int = PAGES_MAX_DEFAULT,
    ) -> Iterator[Action]:
        """Every permitted action, following ``next_token`` to the last page."""
        return _paginate(
            lambda page: self.search_actions(
                subject, resource, candidates=candidates, context=context, page=page
            ),
            _first_page(limit),
            pages_max,
        )


def _send(http: httpx.Client, call: protocol.Call[R]) -> R:
    try:
        response = http.request(
            call.method, call.url, content=call.content(), headers=call.headers()
        )
    except httpx.HTTPError as err:
        raise TransportError(f"{call.method} {call.url}: {err}") from err
    return call.finish(response)


def _first_page(limit: int | None) -> Page:
    if limit is not None and limit < 1:
        # omega answers limit 0 with a token for the same offset, so walking
        # it would never advance.
        raise ValueError("limit must be at least 1 when iterating")
    return Page(limit=limit)


def _paginate(fetch: Callable[[Page], SearchResult[E]], first: Page, pages_max: int) -> Iterator[E]:
    if pages_max < 1:
        raise ValueError("pages_max must be at least 1")
    seen: set[str] = set()
    page: Page | None = first
    while page is not None:
        result = fetch(page)
        yield from result.results
        page = _next_page(result, page, seen, pages_max)


class AsyncClient:
    """The asyncio counterpart of :class:`Client`, with the same methods."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        metadata: PDPMetadata | None = None,
        http_client: httpx.AsyncClient | None = None,
        timeout_s: float = TIMEOUT_S_DEFAULT,
    ) -> None:
        self._endpoints = _endpoints(base_url, metadata)
        self._owns_http = http_client is None
        self._http = http_client or httpx.AsyncClient(timeout=timeout_s)

    @classmethod
    async def discover(
        cls: type[_AsyncClient],
        pdp: str,
        *,
        http_client: httpx.AsyncClient | None = None,
        timeout_s: float = TIMEOUT_S_DEFAULT,
    ) -> _AsyncClient:
        """Build a client from ``<pdp>/.well-known/authzen-configuration`` (§9.2)."""
        http = http_client or httpx.AsyncClient(timeout=timeout_s)
        try:
            metadata = await _send_async(http, protocol.metadata_call(pdp))
        except BaseException:
            if http_client is None:
                await http.aclose()
            raise
        client = cls(metadata=metadata, http_client=http)
        client._owns_http = http_client is None
        return client

    async def aclose(self) -> None:
        if self._owns_http:
            await self._http.aclose()

    async def __aenter__(self: _AsyncClient) -> _AsyncClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def evaluate(
        self,
        subject: Subject,
        action: Action,
        resource: Resource,
        context: JSONObject | None = None,
        *,
        request_id: str | None = None,
    ) -> Decision:
        """See :meth:`Client.evaluate`."""
        call = protocol.evaluation_call(
            self._endpoints,
            subject,
            action,
            resource,
            context,
            request_id or protocol.new_request_id(),
        )
        return await _send_async(self._http, call)

    async def evaluate_many(
        self,
        evaluations: Sequence[Evaluation],
        *,
        subject: Subject | None = None,
        action: Action | None = None,
        resource: Resource | None = None,
        context: JSONObject | None = None,
        semantic: EvaluationsSemantic | None = None,
        request_id: str | None = None,
    ) -> Evaluations:
        """See :meth:`Client.evaluate_many`."""
        call = protocol.evaluations_call(
            self._endpoints,
            evaluations,
            subject=subject,
            action=action,
            resource=resource,
            context=context,
            semantic=semantic,
            request_id=request_id or protocol.new_request_id(),
        )
        return await _send_async(self._http, call)

    async def search_subjects(
        self,
        action: Action,
        resource: Resource,
        *,
        subject_type: str | None = None,
        candidates: Sequence[Subject] | None = None,
        context: JSONObject | None = None,
        page: Page | None = None,
        request_id: str | None = None,
    ) -> SearchResult[Subject]:
        """See :meth:`Client.search_subjects`."""
        call = protocol.subject_search_call(
            self._endpoints,
            subject_type=subject_type,
            candidates=candidates,
            action=action,
            resource=resource,
            context=context,
            page=page,
            request_id=request_id or protocol.new_request_id(),
        )
        return await _send_async(self._http, call)

    async def search_resources(
        self,
        subject: Subject,
        action: Action,
        *,
        resource_type: str | None = None,
        candidates: Sequence[Resource] | None = None,
        context: JSONObject | None = None,
        page: Page | None = None,
        request_id: str | None = None,
    ) -> SearchResult[Resource]:
        """See :meth:`Client.search_resources`."""
        call = protocol.resource_search_call(
            self._endpoints,
            subject=subject,
            action=action,
            resource_type=resource_type,
            candidates=candidates,
            context=context,
            page=page,
            request_id=request_id or protocol.new_request_id(),
        )
        return await _send_async(self._http, call)

    async def search_actions(
        self,
        subject: Subject,
        resource: Resource,
        *,
        candidates: Sequence[Action] | None = None,
        context: JSONObject | None = None,
        page: Page | None = None,
        request_id: str | None = None,
    ) -> SearchResult[Action]:
        """See :meth:`Client.search_actions`."""
        call = protocol.action_search_call(
            self._endpoints,
            subject=subject,
            resource=resource,
            candidates=candidates,
            context=context,
            page=page,
            request_id=request_id or protocol.new_request_id(),
        )
        return await _send_async(self._http, call)

    def iter_subjects(
        self,
        action: Action,
        resource: Resource,
        *,
        subject_type: str | None = None,
        candidates: Sequence[Subject] | None = None,
        context: JSONObject | None = None,
        limit: int | None = None,
        pages_max: int = PAGES_MAX_DEFAULT,
    ) -> AsyncIterator[Subject]:
        """See :meth:`Client.iter_subjects`."""
        return _paginate_async(
            lambda page: self.search_subjects(
                action,
                resource,
                subject_type=subject_type,
                candidates=candidates,
                context=context,
                page=page,
            ),
            _first_page(limit),
            pages_max,
        )

    def iter_resources(
        self,
        subject: Subject,
        action: Action,
        *,
        resource_type: str | None = None,
        candidates: Sequence[Resource] | None = None,
        context: JSONObject | None = None,
        limit: int | None = None,
        pages_max: int = PAGES_MAX_DEFAULT,
    ) -> AsyncIterator[Resource]:
        """See :meth:`Client.iter_resources`."""
        return _paginate_async(
            lambda page: self.search_resources(
                subject,
                action,
                resource_type=resource_type,
                candidates=candidates,
                context=context,
                page=page,
            ),
            _first_page(limit),
            pages_max,
        )

    def iter_actions(
        self,
        subject: Subject,
        resource: Resource,
        *,
        candidates: Sequence[Action] | None = None,
        context: JSONObject | None = None,
        limit: int | None = None,
        pages_max: int = PAGES_MAX_DEFAULT,
    ) -> AsyncIterator[Action]:
        """See :meth:`Client.iter_actions`."""
        return _paginate_async(
            lambda page: self.search_actions(
                subject, resource, candidates=candidates, context=context, page=page
            ),
            _first_page(limit),
            pages_max,
        )


async def _send_async(http: httpx.AsyncClient, call: protocol.Call[R]) -> R:
    try:
        response = await http.request(
            call.method, call.url, content=call.content(), headers=call.headers()
        )
    except httpx.HTTPError as err:
        raise TransportError(f"{call.method} {call.url}: {err}") from err
    return call.finish(response)


async def _paginate_async(
    fetch: Callable[[Page], Awaitable[SearchResult[E]]], first: Page, pages_max: int
) -> AsyncIterator[E]:
    if pages_max < 1:
        raise ValueError("pages_max must be at least 1")
    seen: set[str] = set()
    page: Page | None = first
    while page is not None:
        result = await fetch(page)
        for item in result.results:
            yield item
        page = _next_page(result, page, seen, pages_max)
