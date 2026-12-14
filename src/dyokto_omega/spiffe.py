"""Workload identity from the SPIFFE Workload API, for calling omega over mTLS.

``omega agent`` serves the SPIFFE Workload API on a Unix socket. This module
uses `py-spiffe <https://github.com/HewlettPackard/py-spiffe>`_ to read the
workload's X.509-SVID from it, and presents that SVID as the client
certificate when ``omega server`` runs with ``--require-auth``.

Install with the ``spiffe`` extra: ``pip install "dyokto-omega[spiffe]"``.

The server's own certificate is the operator's ``--tls-cert``, not an SVID,
so it is verified the usual way: against ``cafile`` / ``cadata`` when given,
otherwise the system trust store, with hostname checking.
"""

from __future__ import annotations

import os
import ssl
import tempfile
import threading

import httpx
from cryptography.hazmat.primitives import serialization
from spiffe import SpiffeId, X509Source, X509Svid

from .errors import TransportError
from .models import Subject

__all__ = [
    "SVIDTLSConfig",
    "async_mtls_transport",
    "mtls_transport",
    "ssl_context_for_svid",
    "workload_subject",
]

#: AuthZEN subject type omega uses for SPIFFE IDs.
SUBJECT_TYPE_SPIFFE = "Spiffe"


def workload_subject(spiffe_id: SpiffeId | str, *, type: str = SUBJECT_TYPE_SPIFFE) -> Subject:
    """The AuthZEN subject for a workload, ``{"type": "Spiffe", "id": "spiffe://..."}``."""
    value = str(spiffe_id)
    if not value.startswith("spiffe://"):
        raise ValueError(f"not a SPIFFE ID: {value!r}")
    return Subject(type=type, id=value)


def ssl_context_for_svid(
    svid: X509Svid, *, cafile: str | None = None, cadata: str | None = None
) -> ssl.SSLContext:
    """A client ``SSLContext`` that presents ``svid`` and verifies the server.

    :mod:`ssl` loads a certificate chain only from a file, so the key and
    chain are written to a file in a fresh ``0700`` directory, loaded, and
    removed before this returns.
    """
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=cafile, cadata=cadata)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    key = svid.private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    chain = b"".join(cert.public_bytes(serialization.Encoding.PEM) for cert in svid.cert_chain)
    directory = tempfile.mkdtemp(prefix="dyokto-omega-")
    path = os.path.join(directory, "svid.pem")
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(key + chain)
        context.load_cert_chain(path)
    finally:
        if os.path.exists(path):
            os.remove(path)
        os.rmdir(directory)
    return context


class SVIDTLSConfig:
    """Tracks an :class:`~spiffe.X509Source` and rebuilds the TLS context on rotation.

    omega rotates X.509-SVIDs at half their lifetime. The source pushes each
    new SVID; the next request after that builds a new context, so new
    connections present the current SVID. Existing pooled connections keep
    the SVID they were opened with until they close.
    """

    def __init__(
        self, source: X509Source, *, cafile: str | None = None, cadata: str | None = None
    ) -> None:
        self._source = source
        self._cafile = cafile
        self._cadata = cadata
        self._lock = threading.Lock()
        self._generation = 0
        source.subscribe_for_updates(self._on_update)

    def _on_update(self) -> None:
        with self._lock:
            self._generation += 1

    @property
    def generation(self) -> int:
        """Increases every time the source delivers a new SVID."""
        with self._lock:
            return self._generation

    def build(self) -> ssl.SSLContext:
        return ssl_context_for_svid(
            self._source.get_x509_context().default_svid, cafile=self._cafile, cadata=self._cadata
        )

    def close(self) -> None:
        self._source.unsubscribe_for_updates(self._on_update)


def _build(config: SVIDTLSConfig) -> ssl.SSLContext:
    try:
        return config.build()
    except Exception as err:
        raise TransportError(f"cannot build a TLS context from the X.509-SVID: {err}") from err


class _RotatingTransport(httpx.BaseTransport):
    def __init__(self, config: SVIDTLSConfig, *, owns_config: bool) -> None:
        self._config = config
        self._owns_config = owns_config
        self._lock = threading.Lock()
        self._generation = -1
        self._current: httpx.HTTPTransport | None = None
        # The transport replaced at the previous rotation. It is closed at
        # the next one, by which time no request can still be using it.
        self._retired: httpx.HTTPTransport | None = None

    def _transport(self) -> httpx.HTTPTransport:
        generation = self._config.generation
        with self._lock:
            if self._current is not None and generation == self._generation:
                return self._current
            # Build first: if the SVID cannot be loaded, the transports in
            # use are left as they are.
            fresh = httpx.HTTPTransport(verify=_build(self._config))
            stale = self._retired
            self._retired = self._current
            self._current = fresh
            self._generation = generation
        if stale is not None:
            stale.close()
        return fresh

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        return self._transport().handle_request(request)

    def close(self) -> None:
        with self._lock:
            for transport in (self._current, self._retired):
                if transport is not None:
                    transport.close()
            self._current = None
            self._retired = None
        if self._owns_config:
            self._config.close()


class _AsyncRotatingTransport(httpx.AsyncBaseTransport):
    def __init__(self, config: SVIDTLSConfig, *, owns_config: bool) -> None:
        self._config = config
        self._owns_config = owns_config
        self._lock = threading.Lock()
        self._generation = -1
        self._current: httpx.AsyncHTTPTransport | None = None
        self._retired: httpx.AsyncHTTPTransport | None = None

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        generation = self._config.generation
        stale: httpx.AsyncHTTPTransport | None = None
        with self._lock:
            if self._current is None or generation != self._generation:
                fresh = httpx.AsyncHTTPTransport(verify=_build(self._config))
                stale = self._retired
                self._retired = self._current
                self._current = fresh
                self._generation = generation
            current = self._current
        if stale is not None:
            await stale.aclose()
        return await current.handle_async_request(request)

    async def aclose(self) -> None:
        with self._lock:
            transports = [t for t in (self._current, self._retired) if t is not None]
            self._current = None
            self._retired = None
        for transport in transports:
            await transport.aclose()
        if self._owns_config:
            self._config.close()


def mtls_transport(
    source: X509Source, *, cafile: str | None = None, cadata: str | None = None
) -> httpx.BaseTransport:
    """An ``httpx`` transport that presents the source's current X.509-SVID.

    Use it as ``httpx.Client(transport=mtls_transport(source, cafile=...))``
    and pass that client to :class:`dyokto_omega.Client`. Closing the
    transport stops tracking the source; it does not close the source.
    """
    return _RotatingTransport(SVIDTLSConfig(source, cafile=cafile, cadata=cadata), owns_config=True)


def async_mtls_transport(
    source: X509Source, *, cafile: str | None = None, cadata: str | None = None
) -> httpx.AsyncBaseTransport:
    """The ``httpx.AsyncClient`` counterpart of :func:`mtls_transport`."""
    return _AsyncRotatingTransport(
        SVIDTLSConfig(source, cafile=cafile, cadata=cadata), owns_config=True
    )
