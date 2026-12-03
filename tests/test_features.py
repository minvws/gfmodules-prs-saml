from pathlib import Path

from app.application import setup_fastapi
from app.config import get_config, set_config
from app.features import FEATURES, enabled_features
from tests.saml_helpers import make_bundle


def test_saml_feature_is_disabled_when_saml_is_disabled() -> None:
    setup_fastapi()

    assert enabled_features() == []


def test_saml_feature_is_enabled_when_saml_is_enabled(tmp_path: Path) -> None:
    set_config(get_config().model_copy(update={"saml": make_bundle(tmp_path).config}))
    setup_fastapi()
    ids = [feature.id for feature in enabled_features()]

    assert ids == ["saml_decrypt"]


def test_feature_ids_are_unique() -> None:
    ids = [feature.info.id for feature in FEATURES]

    assert len(ids) == len(set(ids))
