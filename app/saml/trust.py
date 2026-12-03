"""Read operator-provisioned metadata and local decryption material."""

import base64
import binascii
import logging
from datetime import UTC, datetime
from pathlib import Path

import xmlsec
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from gfmodules.logging import LoggingStreams

from app.config import ConfigSaml
from app.saml.material import SamlMaterial
from app.saml.native import xmlsec_operation
from app.saml.rsa_utils import check_rsa_certificate, read_rsa_private_key
from app.saml.structure import NS, idp_metadata_parts, idp_signing_key_parts, parse_xml

logger = logging.getLogger(__name__)


def parse_saml_timestamp(value: str | None) -> datetime:
    if not value:
        raise ValueError("Invalid SAML time")
    try:
        result = datetime.fromisoformat(value)
        if result.tzinfo is None or result.utcoffset() is None:
            raise ValueError
        return result.astimezone(UTC)
    except (ValueError, OverflowError) as exc:
        raise ValueError("Invalid SAML time") from exc


def _build_local_decryption_key_manager(
    private_key: rsa.RSAPrivateKey, key_name: str
) -> xmlsec.KeysManager:
    with xmlsec_operation():
        key = manager = None
        try:
            key = xmlsec.Key.from_memory(
                private_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                ),
                xmlsec.constants.KeyDataFormatPem,
                None,
            )
            key.name = key_name
            manager = xmlsec.KeysManager()
            manager.add_key(key)
            return manager
        finally:
            # The manager copies the key. Drop our native references under the lock.
            del key, manager


def load_material(config: ConfigSaml) -> SamlMaterial:
    try:
        return _load_material(config)
    except (OSError, ValueError, TypeError, binascii.Error, xmlsec.Error) as exc:
        logger.debug(
            "SAML exception", exc_info=exc, extra={"stream": [LoggingStreams.APP]}
        )
        # Fatal startup exceptions can be printed by general error loggers.
        error = ValueError("Invalid SAML key or metadata configuration")
        try:
            raise error from None
        finally:
            error.__context__ = None


def _load_local_decryption_material(
    key_path: Path, cert_path: Path
) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    private_key = read_rsa_private_key(key_path)
    decrypt_cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    if private_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) != decrypt_cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ):
        raise ValueError("Mismatched SAML key")
    return private_key, decrypt_cert


def _load_idp_signing_material(
    metadata_path: Path,
) -> tuple[str, dict[str, bytes], dict[str, x509.Certificate], datetime]:
    metadata = parse_xml(metadata_path.read_bytes())
    issuer, valid_until_values, descriptor = idp_metadata_parts(metadata)
    validity = [parse_saml_timestamp(value) for value in valid_until_values]
    idp_signing_certificates_pem: dict[str, bytes] = {}
    idp_signing_certificates: dict[str, x509.Certificate] = {}
    for key in descriptor.findall("./md:KeyDescriptor", NS):
        parts = idp_signing_key_parts(key, idp_signing_certificates_pem)
        if parts is None:
            continue
        name, encoded = parts
        certificate = x509.load_der_x509_certificate(
            base64.b64decode("".join(encoded.split()), validate=True)
        )
        check_rsa_certificate(certificate)
        try:
            usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
            if not usage.digital_signature:
                raise ValueError("Invalid SAML signing certificate")
        except x509.ExtensionNotFound:
            pass
        idp_signing_certificates_pem[name] = certificate.public_bytes(
            serialization.Encoding.PEM
        )
        idp_signing_certificates[name] = certificate
    return issuer, idp_signing_certificates_pem, idp_signing_certificates, min(validity)


def _load_material(config: ConfigSaml) -> SamlMaterial:
    key_path = config.decryption_key_file
    cert_path = config.decryption_certificate_file
    if (
        config.idp_metadata_file is None
        or not isinstance(key_path, Path)
        or not isinstance(cert_path, Path)
    ):
        raise ValueError("Missing SAML configuration")

    private_key, local_decryption_certificate = _load_local_decryption_material(
        key_path, cert_path
    )
    (
        issuer,
        idp_signing_certificates_pem,
        idp_signing_certificates,
        valid_until,
    ) = _load_idp_signing_material(config.idp_metadata_file)
    local_decryption_key_name = (
        config.decryption_key_name
        or local_decryption_certificate.fingerprint(hashes.SHA256()).hex()
    )
    material = SamlMaterial(
        issuer=issuer,
        idp_signing_certificates_pem=idp_signing_certificates_pem,
        idp_signing_certificates=idp_signing_certificates,
        local_decryption_key_manager=_build_local_decryption_key_manager(
            private_key, local_decryption_key_name
        ),
        local_decryption_certificate=local_decryption_certificate,
        local_decryption_key_name=local_decryption_key_name,
        valid_until=valid_until,
    )
    material.require_active_idp_signing_certificates(datetime.now(UTC))
    return material
