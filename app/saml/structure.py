"""Parse SAML XML and validate the structures used by the TVS profiles."""

import traceback
from collections.abc import Container, Iterator, Sequence

from lxml import etree
from saml2 import create_class_from_xml_string, md, saml, samlp, xmldsig, xmlenc
from saml2.schema import soapenv
from saml2.xml.schema import validate as validate_schema

NS: dict[str, str] = {
    "saml": saml.NAMESPACE,
    "samlp": samlp.NAMESPACE,
    "ds": xmldsig.NAMESPACE,
    "xenc": xmlenc.NAMESPACE,
    "xenc11": "http://www.w3.org/2009/xmlenc11#",
    "md": md.NAMESPACE,
}
INVALID_ENCRYPTED_IDENTIFIER = "Invalid encrypted identifier"
INVALID_SIGNATURE = "Invalid SAML signature"

_ATTRIBUTE_PREFIX = "urn:nl-eid-gdi:1.0:"
_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
_AES256_CBC = NS["xenc"] + "aes256-cbc"
_OAEP = NS["xenc"] + "rsa-oaep-mgf1p"
_OAEP11 = NS["xenc11"] + "rsa-oaep"
_HASHES = {
    NS["ds"] + "sha1",
    NS["xenc"] + "sha256",
    "http://www.w3.org/2001/04/xmldsig-more#sha384",
    NS["xenc"] + "sha512",
}
_MGFS = {
    NS["xenc11"] + "mgf1sha1",
    NS["xenc11"] + "mgf1sha256",
    NS["xenc11"] + "mgf1sha384",
    NS["xenc11"] + "mgf1sha512",
}

type _SignedModel = samlp.ArtifactResponse | samlp.Response | saml.Assertion


def parse_xml(data: bytes) -> etree._Element:
    if not data:
        raise ValueError("Invalid XML")
    parser = etree.XMLParser(
        resolve_entities=False,
        load_dtd=False,
        no_network=True,
        dtd_validation=False,
        recover=False,
        huge_tree=False,
    )
    try:
        root = etree.fromstring(data, parser=parser)
    except (etree.XMLSyntaxError, ValueError) as exc:
        raise ValueError("Invalid XML") from exc
    if root.getroottree().docinfo.doctype:
        raise ValueError("Invalid XML")
    ids: set[str] = set()
    for element in root.iter():
        if not isinstance(element.tag, str):
            continue
        if element.tag.startswith("{http://www.w3.org/2001/XInclude}"):
            raise ValueError("Invalid XML")
        for name, value in element.attrib.items():
            if name in ("ID", "Id", "id", "{http://www.w3.org/XML/1998/namespace}id"):
                if not value or value in ids:
                    raise ValueError("Invalid XML")
                ids.add(value)
    return root


def qualified_tag(name: str) -> str:
    prefix, local_name = name.split(":", 1)
    return str(etree.QName(NS[prefix], local_name))


def child_elements(element: etree._Element) -> list[etree._Element]:
    return [child for child in element if isinstance(child.tag, str)]


def optional(element: etree._Element, path: str) -> etree._Element | None:
    matches = element.findall(path, NS)
    if len(matches) > 1:
        raise ValueError("Invalid SAML structure")
    return matches[0] if matches else None


def one(element: etree._Element, path: str) -> etree._Element:
    match = optional(element, path)
    if match is None:
        raise ValueError("Invalid SAML structure")
    return match


def _artifact(root: etree._Element) -> etree._Element:
    artifact_tag = qualified_tag("samlp:ArtifactResponse")
    for namespace in (soapenv.NAMESPACE, "http://www.w3.org/2003/05/soap-envelope"):
        if root.tag == f"{{{namespace}}}Envelope":
            body = one(root, f"./{{{namespace}}}Body")
            children = child_elements(body)
            if len(children) == 1 and children[0].tag == artifact_tag:
                return children[0]
    raise ValueError("Invalid SAML envelope")


def artifact_response_elements(
    root: etree._Element,
) -> tuple[etree._Element, etree._Element, etree._Element]:
    """Select the original artifact, response, and assertion nodes."""
    artifact = _artifact(root)
    response = one(artifact, "./samlp:Response")
    assertion = one(response, "./saml:Assertion")
    if response.findall("./saml:EncryptedAssertion", NS):
        raise ValueError("Unsupported SAML profile")
    return artifact, response, assertion


def simple_text(element: etree._Element) -> str:
    # Comments disappear during signature canonicalization but can split lxml's
    # .text from a tail. Reject mixed content rather than truncate signed claims.
    value: str | None = element.text
    if len(element) or value is None or not value.strip():
        raise ValueError("Invalid SAML structure")
    return value.strip()


def text(element: etree._Element, path: str) -> str:
    return simple_text(one(element, path))


def _require_signature(condition: bool) -> None:
    if not condition:
        raise ValueError(INVALID_SIGNATURE)


def signature_source(
    element: etree._Element,
) -> tuple[str, str, etree._Element, etree._Element]:
    element_id = element.get("ID", "")
    _require_signature(bool(element_id))
    identities = [
        node
        for node in element.getroottree().getroot().iter()
        for name, value in node.attrib.items()
        if name.rsplit("}", 1)[-1].lower() == "id" and value == element_id
    ]
    _require_signature(len(identities) == 1 and identities[0] is element)
    document = etree.tostring(element, encoding="unicode", with_tail=False)
    signatures = element.findall("./ds:Signature", NS)
    _require_signature(len(signatures) == 1)
    signature = signatures[0]
    key_info = signature.find("./ds:KeyInfo", NS)
    if key_info is None:
        raise ValueError(INVALID_SIGNATURE)
    return element_id, document, signature, key_info


def signature_key_info(
    key_info: etree._Element,
) -> tuple[str, etree._Element | None]:
    children = child_elements(key_info)
    names = key_info.findall("ds:KeyName", NS)
    data = key_info.findall("ds:X509Data", NS)
    _require_signature(len(names) == 1 and len(data) <= 1)
    _require_signature(len(children) == len(names) + len(data))

    # XML comments can split .text from a tail without failing XSD validation.
    _require_signature(len(names[0]) == 0)
    return names[0].text or "", data[0] if data else None


def signature_certificate_text(data: etree._Element) -> str:
    embedded = child_elements(data)
    _require_signature(
        len(embedded) == 1 and embedded[0].tag == qualified_tag("ds:X509Certificate")
    )
    _require_signature(len(embedded[0]) == 0)
    return "".join((embedded[0].text or "").split())


def signed_model_type(element: etree._Element) -> type[_SignedModel]:
    classes: dict[str, type[_SignedModel]] = {
        qualified_tag("samlp:ArtifactResponse"): samlp.ArtifactResponse,
        qualified_tag("samlp:Response"): samlp.Response,
        qualified_tag("saml:Assertion"): saml.Assertion,
    }
    model_type = classes.get(element.tag)
    if model_type is None:
        raise ValueError(INVALID_SIGNATURE)
    return model_type


def _validate_signature_profile(signature: etree._Element, element_id: str) -> None:
    """Validate the TVS enveloped-signature profile after source XSD validation."""
    references = signature.findall("./ds:SignedInfo/ds:Reference", NS)
    _require_signature(
        len(references) == 1 and references[0].get("URI") == f"#{element_id}"
    )
    _require_signature(not signature.findall("./ds:Object", NS))
    canonicalization = signature.find("./ds:SignedInfo/ds:CanonicalizationMethod", NS)
    _require_signature(
        canonicalization is not None and canonicalization.get("Algorithm") == _C14N
    )
    transforms = references[0].findall("./ds:Transforms/ds:Transform", NS)
    _require_signature(
        [node.get("Algorithm") for node in transforms]
        == [f"{NS['ds']}enveloped-signature", _C14N]
    )


def parse_signed_model(
    document: str,
    signature: etree._Element,
    element_id: str,
    model_type: type[_SignedModel],
) -> _SignedModel:
    validate_schema(document)
    _validate_signature_profile(signature, element_id)
    model = create_class_from_xml_string(model_type, document)
    if (
        not isinstance(model, model_type)
        or model.issuer is None
        or not isinstance(model.issuer.text, str)
        or model.signature is None
    ):
        raise ValueError(INVALID_SIGNATURE)
    return model


def single_response_model(responses: Sequence[object]) -> samlp.Response:
    if len(responses) != 1 or not isinstance(responses[0], samlp.Response):
        raise ValueError("Invalid SAML response")
    return responses[0]


def validate_assertion_version(assertion: saml.Assertion) -> None:
    if assertion.version != "2.0":
        raise ValueError("Invalid SAML version")


def issuer_text(model: _SignedModel) -> str | None:
    if model.issuer is None or not isinstance(model.issuer.text, str):
        return None
    return model.issuer.text.strip()


def require_in_response_to(
    artifact: samlp.ArtifactResponse, response: samlp.Response
) -> None:
    if not artifact.in_response_to or not response.in_response_to:
        raise ValueError("Missing SAML correlation")


def reject_status_subcodes(
    artifact: samlp.ArtifactResponse, response: samlp.Response
) -> None:
    for model in (artifact, response):
        if model.status.status_code.status_code is not None:
            raise ValueError("Invalid SAML status")


def assertion_conditions(assertion: saml.Assertion) -> saml.Conditions:
    conditions = assertion.conditions
    if (
        conditions is None
        or len(conditions.audience_restriction) != 1
        or conditions.one_time_use
        or conditions.proxy_restriction
        or conditions.extension_elements
    ):
        raise ValueError("Invalid SAML conditions")
    return conditions


def bearer_confirmation_data(
    assertion: saml.Assertion, *, recipient: str | None, in_response_to: str
) -> saml.SubjectConfirmationData:
    subject = assertion.subject
    if (
        subject is None
        or subject.name_id is None
        or not subject.name_id.text
        or not subject.name_id.text.strip()
        or subject.name_id.format not in (None, saml.NAMEID_FORMAT_TRANSIENT)
        or len(subject.subject_confirmation) != 1
    ):
        raise ValueError("Invalid SAML subject")
    confirmation = subject.subject_confirmation[0]
    data = confirmation.subject_confirmation_data
    if (
        confirmation.method != saml.SCM_BEARER
        or data is None
        or data.recipient != recipient
        or data.in_response_to != in_response_to
        or data.not_before is not None
    ):
        raise ValueError("Invalid SAML bearer")
    return data


def authn_context_class_ref(statement: saml.AuthnStatement) -> str:
    context = statement.authn_context
    if (
        context is None
        or context.authn_context_class_ref is None
        or not isinstance(context.authn_context_class_ref.text, str)
    ):
        raise ValueError("Invalid SAML authentication context")
    return context.authn_context_class_ref.text.strip()


def assertion_attribute_statement(assertion: etree._Element) -> etree._Element:
    return one(assertion, "./saml:AttributeStatement")


def legal_subject_attribute(
    attributes: etree._Element, *, allow_representation: bool
) -> etree._Element | None:
    legal = attributes.findall(
        f"./saml:Attribute[@Name='{_ATTRIBUTE_PREFIX}LegalSubjectID']", NS
    )
    if legal and not allow_representation:
        raise ValueError("SAML representation is unsupported")
    if len(legal) > 1:
        raise ValueError("Ambiguous SAML representation")
    return legal[0] if legal else None


def service_uuid_values(attributes: etree._Element) -> set[str]:
    service = one(
        attributes, f"./saml:Attribute[@Name='{_ATTRIBUTE_PREFIX}ServiceUUID']"
    )
    values = service.findall("./saml:AttributeValue", NS)
    return {simple_text(value) for value in values}


def acting_subject_attribute(attributes: etree._Element) -> etree._Element:
    return one(
        attributes, f"./saml:Attribute[@Name='{_ATTRIBUTE_PREFIX}ActingSubjectID']"
    )


def encrypted_identifiers(attribute: etree._Element) -> Iterator[etree._Element]:
    for value in attribute.findall("./saml:AttributeValue", NS):
        yield one(value, "./saml:EncryptedID")


def _validate_child_structure(element: etree._Element, allowed: set[str]) -> None:
    """Check direct children; descendants cannot substitute required nodes."""
    tags = {qualified_tag(name) for name in allowed}
    if element.text and element.text.strip():
        raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)
    for child in element:
        if child.tag not in tags or (child.tail and child.tail.strip()):
            raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)


def _leaf_text(element: etree._Element) -> str:
    """Return full text; the source XSD has already ruled out element children."""
    return "".join(element.itertext())


def _validate_transport(method: etree._Element) -> None:
    _validate_child_structure(
        method, {"ds:DigestMethod", "xenc11:MGF", "xenc:OAEPparams"}
    )
    transport = method.get("Algorithm")
    if transport not in (_OAEP, _OAEP11):
        raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)
    digest = optional(method, "ds:DigestMethod")
    mgf = optional(method, "xenc11:MGF")
    if digest is not None:
        _validate_child_structure(digest, set())
        if digest.get("Algorithm") not in _HASHES:
            raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)
    if mgf is not None:
        _validate_child_structure(mgf, set())
        if mgf.get("Algorithm") not in _MGFS:
            raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)
    # rsa-oaep-mgf1p fixes MGF1-SHA1, even with a different DigestMethod.
    if transport == _OAEP and mgf is not None:
        raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)


def _validate_key_associations(data: etree._Element, key: etree._Element) -> None:
    references = optional(key, "xenc:ReferenceList")
    if references is not None:
        _validate_child_structure(references, {"xenc:DataReference"})
        reference = one(references, "xenc:DataReference")
        _validate_child_structure(reference, set())
        if not data.get("Id") or reference.get("URI") != "#" + data.get("Id", ""):
            raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)

    data_info = optional(data, "ds:KeyInfo")
    carried = optional(key, "xenc:CarriedKeyName")
    data_name = None
    if data_info is not None:
        _validate_child_structure(data_info, {"ds:KeyName", "ds:RetrievalMethod"})
        data_name = optional(data_info, "ds:KeyName")
        retrieval = optional(data_info, "ds:RetrievalMethod")
        if retrieval is not None:
            _validate_child_structure(retrieval, set())
            if (
                not key.get("Id")
                or retrieval.get("URI") != "#" + key.get("Id", "")
                or retrieval.get("Type", NS["xenc"] + "EncryptedKey")
                != NS["xenc"] + "EncryptedKey"
            ):
                raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)
    if (carried is not None or data_name is not None) and (
        carried is None
        or data_name is None
        or not _leaf_text(carried)
        or _leaf_text(carried) != _leaf_text(data_name)
    ):
        raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)


def select_encrypted_parts(
    encrypted_id: etree._Element,
    recipient: str,
    key_name: str,
) -> tuple[etree._Element, etree._Element]:
    """Select the original EncryptedData and its matching EncryptedKey."""
    if (
        not recipient
        or not key_name
        or encrypted_id.tag != qualified_tag("saml:EncryptedID")
    ):
        raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)
    data = one(encrypted_id, "xenc:EncryptedData")
    _validate_child_structure(
        data, {"xenc:EncryptionMethod", "ds:KeyInfo", "xenc:CipherData"}
    )
    if data.get("Type", NS["xenc"] + "Element") != NS["xenc"] + "Element":
        raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)
    method = one(data, "xenc:EncryptionMethod")
    _validate_child_structure(method, set())
    if method.get("Algorithm") != _AES256_CBC:
        raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)

    matches = []
    for key in encrypted_id.findall("xenc:EncryptedKey", NS):
        if key.get("Recipient") == recipient:
            info = one(key, "ds:KeyInfo")
            name = _leaf_text(one(info, "ds:KeyName"))
            if not name:
                raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)
            if name == key_name:
                _validate_child_structure(info, {"ds:KeyName"})
                matches.append(key)
    if len(matches) != 1:
        raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)
    key = matches[0]
    # Source XSD permits CipherReference instead of CipherValue. Other
    # references are governed by the selected structures and associations.
    for node in (data, key):
        if next(node.iter(qualified_tag("xenc:CipherReference")), None) is not None:
            raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)

    _validate_child_structure(
        key,
        {
            "xenc:EncryptionMethod",
            "ds:KeyInfo",
            "xenc:CipherData",
            "xenc:ReferenceList",
            "xenc:CarriedKeyName",
        },
    )
    _validate_key_associations(data, key)
    _validate_transport(one(key, "xenc:EncryptionMethod"))
    return data, key


def parse_decrypted_name_id(plaintext: bytes) -> etree._Element:
    name_id = None
    try:
        name_id = parse_xml(plaintext)
        if (
            name_id.tag != qualified_tag("saml:NameID")
            or len(name_id)
            or set(name_id.attrib) != {"Format", "NameQualifier"}
            or name_id.get("Format") != saml.NAMEID_FORMAT_PERSISTENT
            or name_id.get("NameQualifier") != "urn:nl-eid-gdi:1.0:id:legacy-BSN"
            or not name_id.text
            or name_id.text != name_id.text.strip()
        ):
            raise ValueError(INVALID_ENCRYPTED_IDENTIFIER)
        return name_id
    except Exception as exc:
        # Release locals in completed parser frames without detaching the error chain.
        traceback.clear_frames(exc.__traceback__)
        raise
    finally:
        # Drop plaintext references even when parsing or validation is interrupted.
        del plaintext, name_id


def idp_metadata_parts(
    metadata: etree._Element,
) -> tuple[str, list[str], etree._Element]:
    if metadata.tag == qualified_tag("md:EntityDescriptor"):
        entity = metadata
    elif metadata.tag == qualified_tag("md:EntitiesDescriptor"):
        entities = metadata.findall("./md:EntityDescriptor[md:IDPSSODescriptor]", NS)
        if len(entities) != 1:
            raise ValueError("Ambiguous SAML metadata")
        entity = entities[0]
    else:
        raise ValueError("Invalid SAML metadata")
    issuer = entity.get("entityID")
    if not issuer or not issuer.strip():
        raise ValueError("Invalid SAML metadata")
    descriptor = one(entity, "./md:IDPSSODescriptor")
    valid_until = [
        value
        for node in (metadata, entity, descriptor)
        if (value := node.get("validUntil")) is not None
    ]
    if not valid_until:
        raise ValueError("Invalid SAML metadata")
    return issuer, valid_until, descriptor


def idp_signing_key_parts(
    key: etree._Element, known_names: Container[str]
) -> tuple[str, str] | None:
    if key.get("use") not in (None, "signing"):
        return None
    names = key.findall("./ds:KeyInfo/ds:KeyName", NS)
    if not any("".join(name.itertext()).strip() for name in names):
        return None
    info = one(key, "./ds:KeyInfo")
    names = info.findall("./ds:KeyName", NS)
    if len(names) != 1 or names[0].xpath("*"):
        raise ValueError("Ambiguous SAML key name")
    # XML comments split .text; preserve the complete KeyName string.
    name = "".join(names[0].itertext())
    if name in known_names:
        raise ValueError("Ambiguous SAML key name")
    return name, text(info, "./ds:X509Data/ds:X509Certificate")
