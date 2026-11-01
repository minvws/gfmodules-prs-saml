"""Synthetic end-to-end SAML processing without Python file writes."""

import os
import sys
from typing import Any


def _reject_write_opens(event: str, args: tuple[Any, ...]) -> None:
    if event != "open":
        return
    _, mode, flags = args
    write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
    temporary_file = getattr(os, "O_TMPFILE", 0)
    if (
        (isinstance(mode, str) and any(char in mode for char in "wax+"))
        or (isinstance(flags, int) and bool(flags & write_flags))
        or (
            temporary_file
            and isinstance(flags, int)
            and flags & temporary_file == temporary_file
        )
    ):
        raise PermissionError("Probe forbids write-capable opens")


# Install before importing the service, crypto libraries and test fixtures.
sys.addaudithook(_reject_write_opens)

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import xmlsec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from lxml import etree

from app.config import ConfigSaml
from app.saml.errors import SamlFailureReason, SamlRejected
from app.saml.material import SamlMaterial
from app.saml.native import build_pysaml2_validation_context
from app.saml.service import SamlService
from app.saml.signatures import verify_signature
from app.saml.structure import NS, parse_decrypted_name_id
from app.saml.trust import _build_local_decryption_key_manager
from tests.saml_helpers import (
    ACS,
    AUDIENCE,
    BSN,
    ENTITY,
    ISSUER,
    LOA,
    NAMEID,
    REPRESENTED_BSN,
    SERVICE,
    Bundle,
    certificate,
    encrypted_identifier,
    message,
    represented_message,
    signed_artifact,
    soap_message,
)


def _require(condition: bool) -> None:
    """Keep probe checks active even when Python optimization is enabled."""
    if not condition:
        raise AssertionError("In-memory probe check failed")


def _in_memory_bundle() -> tuple[Bundle, SamlMaterial]:
    signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    decrypt_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    sign_cert = certificate(signer)
    decrypt_cert = certificate(decrypt_key)
    # Paths satisfy configuration validation but the material is built here.
    config = ConfigSaml(
        enabled=True,
        idp_metadata_file=Path("in-memory-metadata"),
        entity_id=ENTITY,
        audience=AUDIENCE,
        acs_url=ACS,
        service_uuid=SERVICE,
        decryption_key_file=Path("in-memory-key"),
        decryption_certificate_file=Path("in-memory-certificate"),
        allow_representation=True,
        clock_skew_seconds=0,
    )
    key_name = decrypt_cert.fingerprint(hashes.SHA256()).hex()
    material = SamlMaterial(
        issuer=ISSUER,
        idp_signing_certificates_pem={
            "test-signer": sign_cert.public_bytes(serialization.Encoding.PEM)
        },
        idp_signing_certificates={"test-signer": sign_cert},
        local_decryption_key_manager=_build_local_decryption_key_manager(
            decrypt_key, key_name
        ),
        local_decryption_certificate=decrypt_cert,
        local_decryption_key_name=key_name,
        valid_until=datetime.now(UTC) + timedelta(hours=1),
    )
    return Bundle(config, signer, sign_cert, decrypt_key, decrypt_cert), material


def _encrypted_message(
    bundle: Bundle, material: SamlMaterial, key: rsa.RSAPrivateKey, plaintext: bytes
) -> str:
    def replace_identifier(root: etree._Element) -> None:
        value = root.find(
            "./samlp:Response/saml:Assertion/saml:AttributeStatement/"
            "saml:Attribute[@Name='urn:nl-eid-gdi:1.0:ActingSubjectID']/"
            "saml:AttributeValue",
            NS,
        )
        if value is None:
            raise ValueError("Invalid synthetic fixture")
        original = value.find("./saml:EncryptedID", NS)
        if original is None:
            raise ValueError("Invalid synthetic fixture")
        value.replace(
            original,
            encrypted_identifier(
                key,
                plaintext=plaintext,
                recipient=ENTITY,
                key_name=material.local_decryption_key_name,
            ),
        )

    return message(bundle, replace_identifier)


def _expect_rejected(
    service: SamlService, encoded: str, reason: SamlFailureReason
) -> None:
    try:
        service.decrypt(encoded)
    except SamlRejected as error:
        _require(error.reason is reason)
        _require(str(error) == "Invalid SAML response")
        _require(error.__cause__ is not None)
    else:
        raise AssertionError("Expected rejection")


def main() -> None:
    bundle, material = _in_memory_bundle()
    service = SamlService(bundle.config, material, build_pysaml2_validation_context())
    _require(service.material is material)

    result = service.decrypt(message(bundle))
    _require(
        result.model_dump(exclude_none=True)
        == {"personalId": "NL:bsn:" + BSN, "authnContextClassRef": LOA}
    )
    represented = service.decrypt(represented_message(bundle))
    _require(
        represented.model_dump(exclude_none=True)
        == {
            "personalId": "NL:bsn:" + REPRESENTED_BSN,
            "authnContextClassRef": LOA,
            "representedByPersonalId": "NL:bsn:" + BSN,
        }
    )

    malformed = _encrypted_message(
        bundle, material, bundle.decrypt_key, b"<NameID>synthetic-invalid<"
    )
    with patch(
        "app.saml.decryption.parse_decrypted_name_id", wraps=parse_decrypted_name_id
    ) as parse_plaintext:
        _expect_rejected(service, malformed, SamlFailureReason.DECRYPTION_FAILED)
    _require(parse_plaintext.call_count == 1)

    wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    wrong_key_message = _encrypted_message(bundle, material, wrong_key, NAMEID)
    with patch(
        "app.saml.decryption.xmlsec.EncryptionContext",
        wraps=xmlsec.EncryptionContext,
    ) as encryption_context:
        _expect_rejected(
            service, wrong_key_message, SamlFailureReason.DECRYPTION_FAILED
        )
    _require(encryption_context.call_count == 1)

    artifact = signed_artifact(bundle)
    issuer = artifact.find("./saml:Issuer", NS)
    if issuer is None:
        raise ValueError("Invalid synthetic fixture")
    issuer.text = "urn:test:tampered"
    with patch("app.saml.service.verify_signature", wraps=verify_signature) as verify:
        _expect_rejected(
            service,
            soap_message(artifact),
            SamlFailureReason.SIGNATURE_FAILED,
        )
    _require(verify.call_count == 1)

    print("probe-ok")


if __name__ == "__main__":
    try:
        main()
    except BaseException:  # noqa: BLE001 - keep probe failures free of sensitive data
        # Do not print input, keys, library errors or traceback locals on failure.
        raise SystemExit("probe-failed") from None
