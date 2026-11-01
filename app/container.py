from typing import cast

import inject

from app.config import Config
from app.saml.native import build_pysaml2_validation_context
from app.saml.service import SamlService
from app.saml.trust import load_material

_INJECTOR_OWNER = object()  # A non-callable key cannot be bound at runtime.


def configure(config: Config) -> None:
    def bind_services(binder: inject.Binder) -> None:
        binder.bind(Config, config)
        service: SamlService | None = None
        if config.saml.enabled:
            config.saml.validate_for_service()
            material = load_material(config.saml)
            security_context = build_pysaml2_validation_context()
            service = SamlService(config.saml, material, security_context)
        binder.bind(SamlService, service)
        binder.bind(_INJECTOR_OWNER, None)

    injector = inject.configure(bind_services, once=True, bind_in_runtime=False)
    try:
        injector.get_instance(_INJECTOR_OWNER)
    except inject.InjectorException:
        raise RuntimeError(
            "PRS-SAML cannot reuse an injector configured by another component"
        ) from None


def get_saml_service() -> SamlService | None:
    return cast(SamlService | None, inject.instance(SamlService))
