"""Local HTTPS certificate (Lecture 6: HTTPS for all traffic).

For localhost we create a self-signed certificate once and keep it in
instance/certs/. The private key file is readable by the owner only and is
never committed (.gitignore blocks *.key, *.pem and instance/).
The browser will warn that the certificate is self-signed; that is expected
on localhost. A real deployment would use a certificate from a trusted CA.
"""
import ipaddress
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def ensure_local_cert(cert_dir: str) -> tuple[str, str]:
    folder = Path(cert_dir)
    folder.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = folder / "localhost.pem", folder / "localhost.key"
    if cert_path.exists() and key_path.exists():
        return str(cert_path), str(key_path)

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "eXamina local")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]), critical=False)
        .sign(key, hashes.SHA256())
    )

    # Private key: created with owner-only permissions (Lecture 7).
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM,
                                   serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(cert_path), str(key_path)
