"""Against omega with TLS and --require-auth. Run by scripts/e2e.sh.

The client's certificate is the X.509-SVID that ``omega agent`` serves on
the Workload API.
"""

from __future__ import annotations

import os
import ssl
from collections.abc import Iterator

import httpx
import pytest
from spiffe import X509Source

from dyokto_omega import Action, AsyncClient, Client, PDPError, Resource, Subject
from dyokto_omega.spiffe import async_mtls_transport, mtls_transport, workload_subject

URL = os.environ.get("OMEGA_E2E_TLS_URL", "")
SERVER_CA = os.environ.get("OMEGA_E2E_SERVER_CA", "")
pytestmark = [
    pytest.mark.e2e,
    pytest.mark.skipif(not URL, reason="OMEGA_E2E_TLS_URL not set; run scripts/e2e.sh"),
]

READ = Action("read")
REPORT = Resource("Doc", "report")


@pytest.fixture
def source() -> Iterator[X509Source]:
    with X509Source() as source:
        yield source


def test_without_a_client_certificate_the_server_refuses() -> None:
    http = httpx.Client(verify=ssl.create_default_context(cafile=SERVER_CA))
    with Client(URL, http_client=http) as client, pytest.raises(PDPError) as caught:
        client.evaluate(Subject("User", "alice"), READ, REPORT, request_id="no-cert")
    assert caught.value.status_code == 401
    assert caught.value.request_id == "no-cert"
    http.close()


def test_the_svid_authenticates_the_call(source: X509Source) -> None:
    subject = workload_subject(source.get_x509_context().default_svid.spiffe_id)
    assert str(subject.id) == os.environ["OMEGA_E2E_SPIFFE_ID"]
    with httpx.Client(transport=mtls_transport(source, cafile=SERVER_CA)) as http:
        client = Client(URL, http_client=http)
        assert client.evaluate(subject, READ, REPORT)
        assert not client.evaluate(subject, Action("delete"), REPORT)


def test_discovery_over_mtls(source: X509Source) -> None:
    with httpx.Client(transport=mtls_transport(source, cafile=SERVER_CA)) as http:
        client = Client.discover(URL, http_client=http)
        subject = workload_subject(source.get_x509_context().default_svid.spiffe_id)
        assert client.evaluate(subject, READ, REPORT)


@pytest.mark.anyio
async def test_async_client_over_mtls(source: X509Source) -> None:
    subject = workload_subject(source.get_x509_context().default_svid.spiffe_id)
    transport = async_mtls_transport(source, cafile=SERVER_CA)
    async with httpx.AsyncClient(transport=transport) as http:
        client = AsyncClient(URL, http_client=http)
        assert await client.evaluate(subject, READ, REPORT)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"
