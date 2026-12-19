"""TLS certificate loading and generation."""

from __future__ import annotations

import datetime as dt
import ipaddress
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from .state import STATE


def _generate() -> tuple[bytes, bytes]:
    now = dt.datetime.now(dt.UTC)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                    x509.IPAddress(ipaddress.IPv6Address("::1")),
                ],
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return (
        certificate.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ),
    )


def material(tls_dir: str | None = None) -> tuple[str, str]:
    """Return certificate and private-key paths."""
    if STATE.runtime.tls_material is not None:
        return STATE.runtime.tls_material
    if tls_dir:
        directory = Path(tls_dir)
        certificate_path = directory / "fullchain.pem"
        key_path = directory / "privkey.pem"
        if not certificate_path.is_file() or not key_path.is_file():
            msg = f"{directory} must contain fullchain.pem and privkey.pem"
            raise FileNotFoundError(
                msg,
            )
        STATE.runtime.tls_material = (str(certificate_path), str(key_path))
        return STATE.runtime.tls_material
    if STATE.runtime.tls_tempdir is None:
        STATE.runtime.tls_tempdir = tempfile.TemporaryDirectory()
    directory = Path(STATE.runtime.tls_tempdir.name)
    certificate_path = directory / "fullchain.pem"
    key_path = directory / "privkey.pem"
    if not certificate_path.exists() or not key_path.exists():
        certificate, key = _generate()
        directory.mkdir(parents=True, exist_ok=True)
        temporary_certificate = certificate_path.with_suffix(".tmp")
        temporary_certificate.write_bytes(certificate)
        temporary_certificate.replace(certificate_path)
        temporary_key = key_path.with_suffix(".tmp")
        temporary_key.write_bytes(key)
        temporary_key.chmod(0o600)
        temporary_key.replace(key_path)
    STATE.runtime.tls_material = (str(certificate_path), str(key_path))
    return STATE.runtime.tls_material
