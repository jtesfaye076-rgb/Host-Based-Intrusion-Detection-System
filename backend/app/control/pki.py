"""
Public Key Infrastructure (PKI) and Mutual TLS (mTLS) Manager for HIDS Enterprise.
Handles generation, signing, verification, and revocation of X.509 certificates
for secure gRPC communication between the Central Server and Remote Endpoint Agents.
"""
import os
import socket
import ipaddress
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Tuple, Optional, Set

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from backend.app.config import settings

class PKIManager:
    _revoked_endpoints: Set[str] = set()

    @classmethod
    def generate_ca(
        cls,
        cert_path: Path,
        key_path: Path,
        common_name: str = "HIDS Enterprise Root CA",
        validity_days: int = 3650,
    ) -> Tuple[bytes, bytes]:
        """Generates a self-signed Root Certificate Authority."""
        cert_path.parent.mkdir(parents=True, exist_ok=True)
        key_path.parent.mkdir(parents=True, exist_ok=True)

        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "HIDS Enterprise Defense"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ])

        now = datetime.now(timezone.utc)
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=validity_days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, hashes.SHA256())
        )

        cert_bytes = ca_cert.public_bytes(serialization.Encoding.PEM)
        key_bytes = ca_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )

        cert_path.write_bytes(cert_bytes)
        key_path.write_bytes(key_bytes)
        print(f"[+] Root CA Certificate generated at: {cert_path}")
        return cert_bytes, key_bytes

    @classmethod
    def generate_server_cert(
        cls,
        ca_cert_path: Path,
        ca_key_path: Path,
        cert_path: Path,
        key_path: Path,
        server_hostname: Optional[str] = None,
        validity_days: int = 825,
    ) -> Tuple[bytes, bytes]:
        """Generates a Server Certificate signed by the Root CA with Subject Alternative Names."""
        ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
        ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)

        server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        hostname = server_hostname or socket.gethostname()

        subject = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "HIDS Enterprise Defense"),
            x509.NameAttribute(NameOID.COMMON_NAME, hostname),
        ])

        # SANs for server binding
        san_entries = [
            x509.DNSName("localhost"),
            x509.DNSName(hostname),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            x509.IPAddress(ipaddress.IPv4Address("0.0.0.0")),
        ]
        # Include current host IPv4 if resolvable
        try:
            host_ip = socket.gethostbyname(hostname)
            if host_ip not in ("127.0.0.1", "0.0.0.0"):
                san_entries.append(x509.IPAddress(ipaddress.IPv4Address(host_ip)))
        except Exception:
            pass

        now = datetime.now(timezone.utc)
        server_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(server_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=validity_days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .add_extension(
                x509.ExtendedKeyUsage([
                    ExtendedKeyUsageOID.SERVER_AUTH,
                    ExtendedKeyUsageOID.CLIENT_AUTH,
                ]),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )

        cert_bytes = server_cert.public_bytes(serialization.Encoding.PEM)
        key_bytes = server_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )

        cert_path.write_bytes(cert_bytes)
        key_path.write_bytes(key_bytes)
        print(f"[+] Server Certificate generated at: {cert_path}")
        return cert_bytes, key_bytes

    @classmethod
    def generate_agent_cert(
        cls,
        ca_cert_path: Path,
        ca_key_path: Path,
        endpoint_id: str,
        cert_path: Optional[Path] = None,
        key_path: Optional[Path] = None,
        validity_days: int = 825,
    ) -> Tuple[bytes, bytes]:
        """Generates an Agent Certificate signed by the Root CA for an enrolled endpoint."""
        ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
        ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)

        agent_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "HIDS Enterprise Defense"),
            x509.NameAttribute(NameOID.COMMON_NAME, endpoint_id),
        ])

        now = datetime.now(timezone.utc)
        agent_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(agent_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=validity_days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(endpoint_id)]), critical=False)
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )

        cert_bytes = agent_cert.public_bytes(serialization.Encoding.PEM)
        key_bytes = agent_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )

        if cert_path:
            cert_path.parent.mkdir(parents=True, exist_ok=True)
            cert_path.write_bytes(cert_bytes)
        if key_path:
            key_path.parent.mkdir(parents=True, exist_ok=True)
            key_path.write_bytes(key_bytes)

        return cert_bytes, key_bytes

    @classmethod
    def revoke_endpoint(cls, endpoint_id: str):
        """Adds an endpoint to the in-memory certificate revocation blocklist."""
        cls._revoked_endpoints.add(endpoint_id)

    @classmethod
    def is_revoked(cls, endpoint_id: str) -> bool:
        """Checks if an endpoint identity or certificate has been revoked."""
        return endpoint_id in cls._revoked_endpoints
