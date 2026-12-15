"""Generates the local test CA and the TLS certificate for auth.rsk.test and auth.rsk-phish.test.

Keys are created locally in nginx/certs/ and never committed (see .gitignore).
Also prints the SPKI SHA-256 (base64) of the server key, used by Chromium in e2e tests
(--ignore-certificate-errors-spki-list), so the system trust store is not modified.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

OUT = Path(__file__).resolve().parent / "certs"
HOSTS = ["auth.rsk.test", "auth.rsk-phish.test"]


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RSK LAB (test only)")])


def main(force: bool = False) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    if (OUT / "server.pem").exists() and not force:
        print(f"certificates already exist in {OUT}")
    else:
        now = dt.datetime.now(dt.timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(_name("RSK LAB Test Root CA"))
            .issuer_name(_name("RSK LAB Test Root CA"))
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .sign(ca_key, hashes.SHA256())
        )
        srv_key = ec.generate_private_key(ec.SECP256R1())
        srv_cert = (
            x509.CertificateBuilder()
            .subject_name(_name(HOSTS[0]))
            .issuer_name(ca_cert.subject)
            .public_key(srv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in HOSTS]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        (OUT / "ca.pem").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
        (OUT / "server.pem").write_bytes(
            srv_cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM)
        )
        (OUT / "server.key").write_bytes(
            srv_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())
        )
        print(f"generated test CA and server certificate in {OUT}")

    cert = x509.load_pem_x509_certificate((OUT / "server.pem").read_bytes())
    spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    pin = base64.b64encode(hashlib.sha256(spki).digest()).decode()
    (OUT / "spki.txt").write_text(pin)
    print(f"SPKI sha256 (base64): {pin}")


if __name__ == "__main__":
    main(force="--force" in sys.argv)
