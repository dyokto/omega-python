from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest

from dyokto_omega import AsyncClient, Client

BASE = "https://pdp.test"


@dataclass
class FakePDP:
    """Answers each request with the next queued response and records it."""

    responses: list[Callable[[httpx.Request], httpx.Response]] = field(default_factory=list)
    requests: list[httpx.Request] = field(default_factory=list)

    def reply(
        self,
        body: Any,
        *,
        status: int = 200,
        echo: bool = True,
        headers: dict[str, str] | None = None,
    ) -> None:
        def respond(request: httpx.Request) -> httpx.Response:
            out = dict(headers or {})
            if echo and "X-Request-ID" in request.headers:
                out["X-Request-ID"] = request.headers["X-Request-ID"]
            content = body if isinstance(body, bytes) else json.dumps(body).encode()
            return httpx.Response(status, content=content, headers=out)

        self.responses.append(respond)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.responses.pop(0)(request)

    def body(self, index: int = -1) -> Any:
        return json.loads(self.requests[index].content)


@pytest.fixture
def pdp() -> FakePDP:
    return FakePDP()


@pytest.fixture
def client(pdp: FakePDP) -> Client:
    return Client(BASE, http_client=httpx.Client(transport=httpx.MockTransport(pdp.handle)))


@pytest.fixture
def async_client(pdp: FakePDP) -> AsyncClient:
    return AsyncClient(
        BASE, http_client=httpx.AsyncClient(transport=httpx.MockTransport(pdp.handle))
    )


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"
