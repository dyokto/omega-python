"""AuthZEN 1.0 client for omega, with SPIFFE workload identity.

The client speaks the OpenID AuthZEN Authorization API 1.0 Final
Specification to omega's ``/access/v1/*`` endpoints. The optional
:mod:`dyokto_omega.spiffe` module (``pip install "dyokto-omega[spiffe]"``)
reads the workload's SVID from ``omega agent`` for mutual TLS.
"""

from .client import AsyncClient, Client
from .errors import (
    EndpointNotSupportedError,
    OmegaError,
    PDPError,
    ProtocolError,
    TransportError,
)
from .models import (
    Action,
    Decision,
    Evaluation,
    Evaluations,
    EvaluationsSemantic,
    Page,
    PageInfo,
    PDPMetadata,
    Resource,
    SearchResult,
    Subject,
)

__all__ = [
    "Action",
    "AsyncClient",
    "Client",
    "Decision",
    "EndpointNotSupportedError",
    "Evaluation",
    "Evaluations",
    "EvaluationsSemantic",
    "OmegaError",
    "PDPError",
    "PDPMetadata",
    "Page",
    "PageInfo",
    "ProtocolError",
    "Resource",
    "SearchResult",
    "Subject",
    "TransportError",
]
