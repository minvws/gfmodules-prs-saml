"""Verify a supplied TVS response before releasing its decrypted identity."""

import base64
import traceback
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from lxml import etree
from saml2 import saml, samlp
from saml2.response import AuthnResponse, StatusResponse
from saml2.sigver import SecurityContext

from app.config import SAML_LOA_LEVELS, ConfigSaml
from app.models.saml import DecryptResult
from app.saml.decryption import decrypt_identifier
from app.saml.errors import SamlFailureReason, SamlRejected
from app.saml.errors import SamlUnavailable as SamlUnavailable  # noqa: PLC0414
from app.saml.material import SamlMaterial
from app.saml.native import suppress_pysaml2_validation_logs
from app.saml.signatures import verify_signature
from app.saml.structure import (
    NS,
    acting_subject_attribute,
    artifact_response_elements,
    assertion_attribute_statement,
    assertion_conditions,
    authn_context_class_ref,
    bearer_confirmation_data,
    encrypted_identifiers,
    issuer_text,
    legal_subject_attribute,
    parse_xml,
    reject_status_subcodes,
    require_in_response_to,
    service_uuid_values,
    single_response_model,
    validate_assertion_version,
)
from app.saml.trust import parse_saml_timestamp

_RESPONSE_ERRORS = (ValueError, TypeError, etree.Error)
_INVALID_CONDITIONS = SamlFailureReason.INVALID_CONDITIONS_OR_AUDIENCE


@contextmanager
def _reject_as(
    reason: SamlFailureReason,
    errors: type[Exception] | tuple[type[Exception], ...] = _RESPONSE_ERRORS,
) -> Iterator[None]:
    """Classify failures without discarding the original cause."""
    try:
        yield
    except (SamlRejected, SamlUnavailable):
        raise
    except errors as error:
        raise SamlRejected(reason) from error


@dataclass(frozen=True, repr=False)
class _VerifiedResponse:
    assertion: etree._Element
    artifact_model: samlp.ArtifactResponse
    assertion_model: saml.Assertion
    verified_at: datetime


@dataclass(frozen=True, repr=False)
class _ValidatedResponse:
    acting_attribute: etree._Element
    legal_attribute: etree._Element | None
    loa: str


class SamlService:
    def __init__(
        self,
        config: ConfigSaml,
        material: SamlMaterial,
        security_context: SecurityContext,
    ) -> None:
        config.validate_for_service()
        self.config = config
        self.material = material
        self._security_context = security_context

    def decrypt(self, saml_response: str) -> DecryptResult:
        try:
            return self._decrypt_validated_response(
                self._validate_response(self._verify_response_signatures(saml_response))
            )
        except SamlUnavailable as error:
            # This exception is re-raised, so its finished child frames persist.
            traceback.clear_frames(error.__traceback__)
            raise
        except _RESPONSE_ERRORS as error:
            reason = (
                error.reason
                if isinstance(error, SamlRejected)
                else SamlFailureReason.VALIDATION_FAILED
            )
            raise SamlRejected(reason) from error
        finally:
            # Drop this frame's request reference; this is not memory zeroization.
            del saml_response

    def _verify_response_signatures(self, encoded: str) -> _VerifiedResponse:
        with _reject_as(SamlFailureReason.INVALID_FORMAT):
            root = parse_xml(base64.b64decode(encoded, validate=True))
            artifact, response, assertion = artifact_response_elements(root)
        verified_at = datetime.now(UTC)
        try:
            idp_signing_certificates_pem = (
                self.material.require_active_idp_signing_certificates(verified_at)
            )
        except ValueError as exc:
            raise SamlUnavailable("SAML configuration expired") from exc
        with _reject_as(SamlFailureReason.SIGNATURE_FAILED):
            artifact_model = verify_signature(artifact, idp_signing_certificates_pem)
            assertion_model = verify_signature(assertion, idp_signing_certificates_pem)
            if response.findall("./ds:Signature", NS):
                verify_signature(response, idp_signing_certificates_pem)
        return _VerifiedResponse(
            assertion, artifact_model, assertion_model, verified_at
        )

    def _validate_response(self, verified: _VerifiedResponse) -> _ValidatedResponse:
        assertion = verified.assertion
        artifact_model = verified.artifact_model
        assertion_model = verified.assertion_model
        verified_at = verified.verified_at
        with _reject_as(SamlFailureReason.VALIDATION_FAILED, Exception):
            responses = artifact_model.extensions_as_elements("Response", samlp)
        response_model = single_response_model(responses)
        skew = timedelta(seconds=self.config.clock_skew_seconds)
        validate_assertion_version(assertion_model)
        for model in (artifact_model, response_model, assertion_model):
            if parse_saml_timestamp(model.issue_instant) > verified_at + skew:
                raise ValueError("Invalid SAML issue time")
            issuer = issuer_text(model)
            if issuer is None or issuer != self.material.issuer:
                raise SamlRejected(
                    SamlFailureReason.INVALID_ISSUER, "Invalid SAML issuer"
                )
        require_in_response_to(artifact_model, response_model)
        if response_model.destination != self.config.acs_url:
            raise ValueError("Invalid SAML destination")

        artifact_validator = StatusResponse(
            self._security_context,
            timeslack=self.config.clock_skew_seconds,
            asynchop=False,
        )
        artifact_validator.response = artifact_model
        authn = self._build_authn_response(response_model, assertion_model)
        reject_status_subcodes(artifact_model, response_model)

        # TVS requires bounded conditions and one audience restriction.
        with _reject_as(_INVALID_CONDITIONS):
            conditions = assertion_conditions(assertion_model)
            if parse_saml_timestamp(conditions.not_before) >= parse_saml_timestamp(
                conditions.not_on_or_after
            ):
                raise ValueError("Invalid SAML conditions")
        data = bearer_confirmation_data(
            assertion_model,
            recipient=self.config.acs_url,
            in_response_to=response_model.in_response_to,
        )
        # Require a time with a timezone; PySAML2 handles the expiry comparison.
        parse_saml_timestamp(data.not_on_or_after)
        # These are the real library response, time, audience and subject checks;
        # avoid its identity-conversion/decrypt_keys path, which writes key files.
        with (
            _reject_as(SamlFailureReason.VALIDATION_FAILED, Exception),
            suppress_pysaml2_validation_logs(),
        ):
            if (
                not artifact_validator.verify()
                or not StatusResponse.verify(authn)
                or not authn.authn_statement_ok()
            ):
                raise ValueError("Invalid SAML response")
            with _reject_as(_INVALID_CONDITIONS, Exception):
                if not authn.condition_ok():
                    raise ValueError("Invalid SAML response")
            # Address was never checked here. Omit it only from the verified
            # subject model so PySAML2 does not impose IP syntax; the
            # source-XSD-validated and signed XML tree remains untouched.
            data.address = None
            if not authn.get_subject():
                raise ValueError("Invalid SAML response")

        statement_model = assertion_model.authn_statement[0]
        if parse_saml_timestamp(statement_model.authn_instant) > verified_at + skew:
            raise ValueError("Invalid SAML authentication time")
        loa = authn_context_class_ref(statement_model)
        if (
            loa not in SAML_LOA_LEVELS
            or SAML_LOA_LEVELS[loa] < SAML_LOA_LEVELS[self.config.minimum_loa]
        ):
            raise ValueError("Unsupported SAML authentication level")
        attributes = assertion_attribute_statement(assertion)
        legal = legal_subject_attribute(
            attributes, allow_representation=self.config.allow_representation
        )
        if self.config.service_uuid not in service_uuid_values(attributes):
            raise ValueError("Invalid SAML service")
        acting = acting_subject_attribute(attributes)
        return _ValidatedResponse(acting, legal, loa)

    def _decrypt_validated_response(
        self, validated: _ValidatedResponse
    ) -> DecryptResult:
        acting_bsn = None
        represented_bsn = None
        try:
            with _reject_as(SamlFailureReason.DECRYPTION_FAILED):
                acting_bsn = self._decrypt_bsn_from_attribute(
                    validated.acting_attribute
                )
                if validated.legal_attribute is None:
                    return DecryptResult(
                        personalId="NL:bsn:" + acting_bsn,
                        authnContextClassRef=validated.loa,
                    )

                represented_bsn = self._decrypt_bsn_from_attribute(
                    validated.legal_attribute
                )
                return DecryptResult(
                    personalId="NL:bsn:" + represented_bsn,
                    authnContextClassRef=validated.loa,
                    representedByPersonalId="NL:bsn:" + acting_bsn,
                )
        finally:
            # Drop local references if a later identity interrupts processing.
            acting_bsn = None
            represented_bsn = None

    def _build_authn_response(
        self, response_model: samlp.Response, assertion_model: saml.Assertion
    ) -> AuthnResponse:
        authn = AuthnResponse(
            self._security_context,
            [],
            self.config.audience,
            return_addrs=[self.config.acs_url],
            timeslack=self.config.clock_skew_seconds,
            asynchop=True,
            allow_unsolicited=True,
            conv_info={"entity_id": self.config.audience},
        )
        authn.response = response_model
        authn.assertion = assertion_model
        return authn

    def _decrypt_bsn_from_attribute(self, attribute: etree._Element) -> str:
        identities: set[str] = set()
        name_id = None
        try:
            for encrypted in encrypted_identifiers(attribute):
                # A multi-recipient response may include copies for other parties.
                if not any(
                    key.get("Recipient") == self.config.entity_id
                    for key in encrypted.findall("./xenc:EncryptedKey", NS)
                ):
                    continue
                name_id = decrypt_identifier(
                    encrypted,
                    self.material.local_decryption_key_manager,
                    self.config.entity_id or "",
                    self.material.local_decryption_key_name,
                )
                identities.add(self._require_valid_bsn(name_id.text))
                name_id = None
            if len(identities) != 1:
                raise ValueError("Missing or ambiguous SAML identity")
            return identities.pop()
        finally:
            # Do not retain earlier decrypted values in interrupted frames.
            name_id = None
            identities.clear()

    @staticmethod
    def _require_valid_bsn(value: str | None) -> str:
        if (
            value is None
            or len(value) != 9
            or not value.isascii()
            or not value.isdigit()
        ):
            raise ValueError("Invalid SAML identifier")
        digits = [int(digit) for digit in value]
        if (
            sum(digit * (9 - i) for i, digit in enumerate(digits[:-1])) - digits[-1]
        ) % 11:
            raise ValueError("Invalid SAML identifier")
        return value
