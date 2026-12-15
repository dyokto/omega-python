from __future__ import annotations

import datetime
import os
import ssl
import tempfile
from collections.abc import Callable
from typing import Any, cast

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from spiffe import SpiffeId, X509Source, X509Svid

from dyokto_omega import Subject, TransportError
from dyokto_omega.spiffe import (
    SVIDTLSConfig,
    _RotatingTransport,
    ssl_context_for_svid,
    workload_subject,
)

ID = "spiffe://omega.local/py/app"


def make_svid(spiffe_id: str = ID) -> X509Svid:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "svid")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "svid")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(minutes=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_id)]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return X509Svid(SpiffeId(spiffe_id), [cert], key)


class FakeSource:
    def __init__(self) -> None:
        self.svid = make_svid()
        self.callbacks: list[Callable[[], None]] = []

    def get_x509_context(self) -> Any:
        return type("Context", (), {"default_svid": self.svid})()

    def subscribe_for_updates(self, callback: Callable[[], None]) -> None:
        self.callbacks.append(callback)

    def unsubscribe_for_updates(self, callback: Callable[[], None]) -> None:
        self.callbacks.remove(callback)

    def rotate(self) -> None:
        self.svid = make_svid()
        for callback in self.callbacks:
            callback()


def as_source(fake: FakeSource) -> X509Source:
    return cast(X509Source, cast(Any, fake))


def test_workload_subject_uses_omegas_spiffe_type() -> None:
    assert workload_subject(SpiffeId(ID)) == Subject("Spiffe", ID)
    assert workload_subject(ID, type="workload") == Subject("workload", ID)


def test_workload_subject_rejects_a_non_spiffe_id() -> None:
    with pytest.raises(ValueError, match="not a SPIFFE ID"):
        workload_subject("https://example.com")


def test_ssl_context_loads_the_svid_and_leaves_no_key_on_disk(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    context = ssl_context_for_svid(make_svid())
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert os.listdir(tmp_path) == []


def test_config_tracks_rotation_and_unsubscribes() -> None:
    fake = FakeSource()
    config = SVIDTLSConfig(as_source(fake))
    assert config.generation == 0
    fake.rotate()
    assert config.generation == 1
    config.close()
    assert fake.callbacks == []


def test_transport_rebuilds_after_rotation_only() -> None:
    fake = FakeSource()
    transport = _RotatingTransport(SVIDTLSConfig(as_source(fake)), owns_config=True)
    first = transport._transport()
    assert transport._transport() is first
    fake.rotate()
    second = transport._transport()
    assert second is not first
    fake.rotate()
    assert transport._transport() is not second
    transport.close()
    assert fake.callbacks == []


def test_failed_rebuild_keeps_the_transports_in_use(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeSource()
    config = SVIDTLSConfig(as_source(fake))
    transport = _RotatingTransport(config, owns_config=True)
    first = transport._transport()
    fake.rotate()
    second = transport._transport()
    closed: list[object] = []
    monkeypatch.setattr(httpx.HTTPTransport, "close", lambda self: closed.append(self))

    def broken() -> ssl.SSLContext:
        raise RuntimeError("workload api down")

    fake.rotate()
    monkeypatch.setattr(config, "build", broken)
    with pytest.raises(TransportError, match="workload api down"):
        transport._transport()
    assert transport._current is second
    assert transport._retired is first
    assert closed == []

    monkeypatch.undo()
    third = transport._transport()
    assert transport._current is third
    assert transport._retired is second
    transport.close()
