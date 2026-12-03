"""Verify the SAML enveloped-signature profile against pinned metadata keys."""

import base64
from typing import Any

import xmlsec
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from lxml import etree

from app.saml.errors import SamlUnavailable
from app.saml.native import suppress_pysaml2_validation_logs, xmlsec_operation
from app.saml.structure import (
    INVALID_SIGNATURE,
    parse_signed_model,
    signature_certificate_text,
    signature_key_info,
    signature_source,
    signed_model_type,
)

_RSA_METHODS = (
    xmlsec.constants.TransformRsaSha256,
    xmlsec.constants.TransformRsaSha384,
    xmlsec.constants.TransformRsaSha512,
)
_DIGEST_METHODS = (
    xmlsec.constants.TransformSha256,
    xmlsec.constants.TransformSha384,
    xmlsec.constants.TransformSha512,
)


def _select_certificate(
    key_info: etree._Element, certificates: dict[str, bytes]
) -> bytes:
    name, data = signature_key_info(key_info)
    if name not in certificates:
        raise ValueError(INVALID_SIGNATURE)
    selected = certificates[name]

    if data is not None:
        encoded = signature_certificate_text(data)
        if x509.load_pem_x509_certificate(selected).public_bytes(
            serialization.Encoding.DER
        ) != base64.b64decode(encoded, validate=True):
            raise ValueError(INVALID_SIGNATURE)

    return selected


def _verify_native(
    element: etree._Element, signature: etree._Element, certificate: bytes
) -> None:
    with xmlsec_operation():
        context = xmlsec.SignatureContext()
        try:
            context.enabled_reference_uris = (
                xmlsec.constants.TransformUriTypeSameDocument
            )
            context.key = xmlsec.Key.from_memory(
                certificate, xmlsec.constants.KeyDataFormatCertPem
            )
            context.register_id(element, "ID")
            for method in _RSA_METHODS:
                context.enable_signature_transform(method)
            context.enable_signature_transform(xmlsec.constants.TransformExclC14N)
            for method in _DIGEST_METHODS:
                context.enable_reference_transform(method)
            context.enable_reference_transform(xmlsec.constants.TransformEnveloped)
            context.enable_reference_transform(xmlsec.constants.TransformExclC14N)
            context.verify(signature)
        finally:
            del context


def verify_signature(element: etree._Element, certificates: dict[str, bytes]) -> Any:
    """Check the original SAML XML and verify it in memory, without an adapter."""
    try:
        element_id, document, signature, key_info = signature_source(element)
        certificate = _select_certificate(key_info, certificates)
        model_type = signed_model_type(element)
    except SamlUnavailable as exc:
        raise SamlUnavailable() from exc
    except (ValueError, TypeError, etree.LxmlError) as exc:
        raise ValueError(INVALID_SIGNATURE) from exc

    try:
        with suppress_pysaml2_validation_logs():
            model = parse_signed_model(document, signature, element_id, model_type)
            _verify_native(element, signature, certificate)
        return model
    except SamlUnavailable as exc:
        raise SamlUnavailable() from exc
    except Exception as exc:
        raise ValueError(INVALID_SIGNATURE) from exc
