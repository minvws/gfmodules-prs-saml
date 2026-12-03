"""Typed SAML processing errors."""

from enum import StrEnum


class SamlFailureReason(StrEnum):
    INVALID_FORMAT = "invalid_format"
    SIGNATURE_FAILED = "signature_failed"
    INVALID_ISSUER = "invalid_issuer"
    INVALID_CONDITIONS_OR_AUDIENCE = "invalid_conditions_or_audience"
    VALIDATION_FAILED = "validation_failed"
    DECRYPTION_FAILED = "decryption_failed"
    CONFIGURATION_UNAVAILABLE = "configuration_unavailable"
    UNKNOWN = "unknown"


class SamlRejected(ValueError):
    """A rejected response with an input-independent diagnostic reason."""

    def __init__(
        self, reason: SamlFailureReason, message: str = "Invalid SAML response"
    ) -> None:
        super().__init__(message)
        self.reason = reason


class SamlUnavailable(ValueError):
    """Previously loaded trust/key material is no longer usable."""

    reason = SamlFailureReason.CONFIGURATION_UNAVAILABLE

    def __init__(self, message: str = "SAML configuration unavailable") -> None:
        super().__init__(message)


class SamlDisabled(SamlUnavailable):
    """No SAML service is configured."""


class SamlProcessingError(Exception):
    """An unexpected SAML failure with a generic message."""
