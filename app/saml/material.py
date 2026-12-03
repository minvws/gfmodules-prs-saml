"""Loaded SAML trust and decryption material."""

from dataclasses import dataclass, field
from datetime import datetime

import xmlsec
from cryptography import x509


def certificate_is_current(cert: x509.Certificate, now: datetime) -> bool:
    return cert.not_valid_before_utc <= now < cert.not_valid_after_utc


@dataclass(frozen=True)
class SamlMaterial:
    issuer: str
    idp_signing_certificates_pem: dict[str, bytes]
    idp_signing_certificates: dict[str, x509.Certificate]
    local_decryption_key_manager: xmlsec.KeysManager = field(repr=False)
    local_decryption_certificate: x509.Certificate
    local_decryption_key_name: str
    valid_until: datetime

    def active_idp_signing_certificates(self, now: datetime) -> dict[str, bytes]:
        """Select current IdP signing certificates as PEM."""
        return {
            name: self.idp_signing_certificates_pem[name]
            for name, cert in self.idp_signing_certificates.items()
            if certificate_is_current(cert, now)
        }

    def require_active_idp_signing_certificates(
        self, now: datetime
    ) -> dict[str, bytes]:
        """Return active IdP signers only if all required material is usable."""
        if now >= self.valid_until or not certificate_is_current(
            self.local_decryption_certificate, now
        ):
            raise ValueError("Expired SAML configuration")
        active = self.active_idp_signing_certificates(now)
        if not active:
            raise ValueError("Expired SAML configuration")
        return active
