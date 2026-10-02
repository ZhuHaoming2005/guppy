"""Generate per-run mutual-TLS material for local GUPPY scripts.

The repository intentionally does not carry reusable TLS private keys.  The
performance benchmark uses a caller-provided seed for reproducibility, while
interactive demos and experiments use :func:`write_ephemeral_tls_material` to
create a fresh CA and one unique leaf for every node in their disposable run
directory.
"""

from __future__ import annotations

import hashlib
import ipaddress
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
    )
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
except ImportError as error:  # pragma: no cover - exercised only on an unprepared host.
    raise SystemExit(
        "GUPPY scripts require the Python 'cryptography' package for ephemeral "
        "TLS certificates. Install it with: python -m pip install cryptography"
    ) from error


TlsMaterial = tuple[bytes, bytes, str]


def _derived_seed(seed: str, purpose: str, namespace: str) -> bytes:
    return hashlib.sha256(f"{namespace}:{seed}:{purpose}".encode()).digest()


def _certificate_serial(seed: bytes) -> int:
    return max(1, int.from_bytes(hashlib.sha256(seed).digest()[:20], "big") >> 1)


def generate_tls_material(
    seed: str,
    node_count: int,
    *,
    namespace: str = "guppy-performance",
    common_name_prefix: str = "GUPPY benchmark",
) -> tuple[bytes, dict[int, TlsMaterial]]:
    """Return a CA and one localhost client/server leaf per node.

    The defaults provide deterministic certificate derivation for the
    performance benchmark. Other callers should use a distinct namespace.
    """

    if node_count <= 0:
        raise ValueError("TLS node count must be positive")

    ca_key = Ed25519PrivateKey.from_private_bytes(
        _derived_seed(seed, "tls-ca", namespace)
    )
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, f"{common_name_prefix} CA")]
    )
    valid_from = datetime(2020, 1, 1, tzinfo=timezone.utc)
    valid_until = datetime(2100, 1, 1, tzinfo=timezone.utc)
    ca_certificate = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(
            _certificate_serial(
                _derived_seed(seed, "tls-ca-certificate", namespace)
            )
        )
        .not_valid_before(valid_from)
        .not_valid_after(valid_until)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, algorithm=None)
    )
    ca_pem = ca_certificate.public_bytes(Encoding.PEM)

    materials: dict[int, TlsMaterial] = {}
    for node_id in range(1, node_count + 1):
        key = Ed25519PrivateKey.from_private_bytes(
            _derived_seed(seed, f"tls-node-{node_id}", namespace)
        )
        subject = x509.Name(
            [
                x509.NameAttribute(
                    NameOID.COMMON_NAME,
                    f"{common_name_prefix} node {node_id}",
                )
            ]
        )
        certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(
                _certificate_serial(
                    _derived_seed(
                        seed,
                        f"tls-node-{node_id}-certificate",
                        namespace,
                    )
                )
            )
            .not_valid_before(valid_from)
            .not_valid_after(valid_until)
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName("localhost"),
                        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    ]
                ),
                critical=False,
            )
            .add_extension(
                x509.ExtendedKeyUsage(
                    [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
                ),
                critical=False,
            )
            .sign(ca_key, algorithm=None)
        )
        certificate_pem = certificate.public_bytes(Encoding.PEM)
        private_key_pem = key.private_bytes(
            Encoding.PEM,
            PrivateFormat.PKCS8,
            NoEncryption(),
        )
        fingerprint = hashlib.sha256(
            certificate.public_bytes(Encoding.DER)
        ).hexdigest()
        materials[node_id] = (certificate_pem, private_key_pem, fingerprint)
    return ca_pem, materials


def write_ephemeral_tls_material(
    run_root: Path,
    node_ids: Iterable[int],
    *,
    context: str,
) -> dict[int, str]:
    """Write fresh per-node TLS files below a disposable run directory."""

    ids = tuple(node_ids)
    if ids != tuple(range(1, len(ids) + 1)):
        raise ValueError("TLS node IDs must be the contiguous range 1..N")

    seed = secrets.token_hex(32)
    ca_pem, materials = generate_tls_material(
        seed,
        len(ids),
        namespace="guppy-ephemeral-tls",
        common_name_prefix=f"GUPPY {context}",
    )
    fingerprints: dict[int, str] = {}
    for node_id in ids:
        tls_root = run_root / f"node-{node_id}" / "tls"
        tls_root.mkdir(parents=True, exist_ok=True)
        certificate_pem, private_key_pem, fingerprint = materials[node_id]
        (tls_root / "ca.pem").write_bytes(ca_pem)
        (tls_root / "node-cert.pem").write_bytes(certificate_pem)
        private_key_path = tls_root / "node-key.pem"
        private_key_path.write_bytes(private_key_pem)
        private_key_path.chmod(0o600)
        fingerprints[node_id] = fingerprint
    return fingerprints
