"""Local XML Encryption for the signed TVS ActingSubjectID profile."""

import copy

import xmlsec
from lxml import etree

from app.saml.errors import SamlUnavailable
from app.saml.native import xmlsec_operation
from app.saml.structure import (
    INVALID_ENCRYPTED_IDENTIFIER,
    optional,
    parse_decrypted_name_id,
    select_encrypted_parts,
)


def _aes_context(content_key: bytes | etree._Element) -> xmlsec.EncryptionContext:
    """Build the data context while the caller holds the xmlsec lock."""
    data_context = None
    try:
        if not isinstance(content_key, bytes):
            raise TypeError(INVALID_ENCRYPTED_IDENTIFIER)
        # xmlsec can truncate longer AES keys. Check the exact length first.
        if len(content_key) != 32:
            raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)
        data_context = xmlsec.EncryptionContext()
        data_context.key = xmlsec.Key.from_binary_data(
            xmlsec.constants.KeyDataAes, content_key
        )
        return data_context
    finally:
        del data_context, content_key


def decrypt_identifier(
    encrypted_id: etree._Element,
    keys_manager: xmlsec.KeysManager,
    recipient: str,
    key_name: str,
) -> etree._Element:
    """Decrypt an EncryptedID from an XSD-checked, verified assertion.

    The shared manager contains only the validated local key and is not
    modified here. Each decrypt uses fresh contexts.
    The configured recipient and certificate KeyName select exactly one direct
    sibling EncryptedKey. Received key material and external references never
    influence the private-key operation.
    """
    plaintext = None
    try:
        data, key = select_encrypted_parts(encrypted_id, recipient, key_name)
        # Only detached copies are handed to xmlsec; the verified tree is intact.
        data = copy.deepcopy(data)
        key = copy.deepcopy(key)
        data.attrib.pop("Type", None)
        key.attrib.pop("Type", None)
        original_info = optional(data, "ds:KeyInfo")
        if original_info is not None:
            data.remove(original_info)

        try:
            with xmlsec_operation():
                plaintext = _aes_context(
                    xmlsec.EncryptionContext(keys_manager).decrypt(key)
                ).decrypt(data)
            if not isinstance(plaintext, bytes):
                raise TypeError(INVALID_ENCRYPTED_IDENTIFIER)
            return parse_decrypted_name_id(plaintext)
        except SamlUnavailable as exc:
            raise SamlUnavailable() from exc
        except Exception as exc:
            raise ValueError(INVALID_ENCRYPTED_IDENTIFIER) from exc
    except SamlUnavailable:
        raise
    except (ValueError, TypeError, AttributeError, etree.LxmlError) as exc:
        raise ValueError(INVALID_ENCRYPTED_IDENTIFIER) from exc
    finally:
        # Drop references from any retained traceback; this is not zeroization.
        plaintext = None
        del keys_manager
