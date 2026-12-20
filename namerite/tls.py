"""TLS certificate loading and generation."""

from __future__ import annotations

import datetime as dt
import ipaddress
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

from .state import STATE


def _generate() -> tuple[bytes, bytes]:
    now = dt.datetime.now(dt.UTC)
    key = ed25519.Ed25519PrivateKey.generate()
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
        .sign(key, algorithm=None)
    )
    return (
        certificate.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


def material(tls_dir: str | None = None) -> tuple[str, str]:
    """Return certificate and private-key paths."""
    if STATE.runtime.tls_material is not None:
        return STATE.runtime.tls_material
    if tls_dir:
        directory = Path(tls_dir)
        classic_certificate = directory / "fullchain.pem"
        classic_key = directory / "privkey.pem"
        classic_used = classic_certificate.exists() or classic_key.exists()
        certificates = sorted(directory.glob("*.crt"))
        domain_used = bool(certificates) or any(directory.glob("*.key"))
        if classic_used and domain_used:
            msg = f"{directory} mixes certificate naming schemes"
            raise FileNotFoundError(msg)
        if classic_used:
            certificate_path = classic_certificate
            key_path = classic_key
        elif len(certificates) == 1:
            certificate_path = certificates[0]
            key_path = certificate_path.with_suffix(".key")
        else:
            msg = (
                f"{directory} must contain fullchain.pem and privkey.pem "
                "or one .crt/.key pair"
            )
            raise FileNotFoundError(msg)
        if not certificate_path.is_file() or not key_path.is_file():
            msg = (
                f"{directory} must contain fullchain.pem and privkey.pem "
                "or one .crt/.key pair"
            )
            raise FileNotFoundError(msg)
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
