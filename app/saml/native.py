"""Coordinate xmlsec operations and PySAML2 validation setup."""

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Lock

import xmlsec
from saml2.sigver import CryptoBackend, SecurityContext

_LOCK = Lock()
_VALIDATING: ContextVar[bool] = ContextVar("saml_validation", default=False)


def _outside_validation(_record: logging.LogRecord) -> bool:
    return not _VALIDATING.get()


# PySAML2 can log whole messages and identifiers. Do not silence unrelated
# threads or other callers of these library loggers.
for _name in ("saml2.sigver", "saml2.response"):
    logging.getLogger(_name).addFilter(_outside_validation)


@contextmanager
def suppress_pysaml2_validation_logs() -> Iterator[None]:
    with _VALIDATING.set(True):
        yield


def build_pysaml2_validation_context() -> SecurityContext:
    """Prepare the keyless context required by PySAML2's model validators."""
    with suppress_pysaml2_validation_logs():
        return SecurityContext(CryptoBackend(), only_use_keys_in_metadata=True)


@contextmanager
def xmlsec_operation() -> Iterator[None]:
    """Guard app-owned xmlsec calls; unrelated native users remain uncoordinated."""
    with _LOCK:
        xmlsec.enable_debug_trace(False)
        yield
