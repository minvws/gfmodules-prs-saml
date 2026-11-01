from collections.abc import Callable
from dataclasses import dataclass

from pydantic import BaseModel

from app.container import get_saml_service


class FeatureInfo(BaseModel):
    id: str
    title: str
    description: str


@dataclass(frozen=True)
class Feature:
    info: FeatureInfo
    enabled: Callable[[], bool]


FEATURES: list[Feature] = [
    Feature(
        info=FeatureInfo(
            id="saml_decrypt",
            title="SAML verification and decryption",
            description=(
                "Verify a TVS SAML ArtifactResponse and decrypt its personal ID "
                "for the PRS"
            ),
        ),
        enabled=lambda: get_saml_service() is not None,
    ),
]


def enabled_features() -> list[FeatureInfo]:
    return [feature.info for feature in FEATURES if feature.enabled()]
