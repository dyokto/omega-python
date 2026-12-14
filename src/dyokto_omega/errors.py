"""Exceptions raised by the client.

Every exception derives from :class:`OmegaError`, so a caller that only
needs "did I get a decision" can catch that one type and deny.
"""

from __future__ import annotations


class OmegaError(Exception):
    """Base class. No decision was obtained; the caller should deny."""


class TransportError(OmegaError):
    """The request did not complete: connection, TLS, or timeout failure.

    The underlying ``httpx`` exception is chained as ``__cause__``.
    """


class PDPError(OmegaError):
    """The PDP answered with an HTTP error status (AuthZEN 1.0 §10.1.2).

    A deny is not an error: it is ``200`` with ``"decision": false``. This
    exception means the request itself was refused or could not be served.
    """

    def __init__(
        self,
        status_code: int,
        message: str,
        *,
        request_id: str | None,
        retry_after_s: float | None,
    ) -> None:
        super().__init__(f"PDP returned HTTP {status_code}: {message}")
        self.status_code = status_code
        self.message = message
        self.request_id = request_id
        # omega answers 503 with Retry-After when the replica is not the
        # leader or its policy directory is stale.
        self.retry_after_s = retry_after_s


class ProtocolError(OmegaError):
    """The PDP's answer does not conform to AuthZEN 1.0.

    Raised for a body that is not the specified shape, a missing or changed
    ``X-Request-ID`` echo (§10.1.3), a batch response that cannot follow from
    the requested semantic (§7.1.2.1), or metadata that fails validation
    (§9.2.3). The answer is never used.
    """


class EndpointNotSupportedError(OmegaError):
    """The PDP's metadata does not advertise the endpoint (AuthZEN 1.0 §9.1.1)."""
