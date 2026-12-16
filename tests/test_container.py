from pathlib import Path

import inject
import pytest
from fastapi.testclient import TestClient
from pytest_mock import MockerFixture
from saml2.sigver import SecurityContext

from app.application import setup_fastapi, setup_logging
from app.config import Config, ConfigSaml, get_config
from app.container import get_saml_service
from app.saml.material import SamlMaterial
from app.saml.trust import load_material
from tests.saml_helpers import make_bundle, message


def test_apps_reuse_the_first_configured_saml_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture
) -> None:
    first_bundle = make_bundle(tmp_path / "first")
    second_bundle = make_bundle(tmp_path / "second")
    first_config = get_config().model_copy(update={"saml": first_bundle.config})
    second_config = get_config().model_copy(update={"saml": second_bundle.config})
    loaded: list[tuple[ConfigSaml, SamlMaterial]] = []

    def observe_load(config: ConfigSaml) -> SamlMaterial:
        material = load_material(config)
        loaded.append((config, material))
        return material

    monkeypatch.setattr("app.container.load_material", observe_load)
    init_context = mocker.spy(SecurityContext, "__init__")
    setup_logging()
    monkeypatch.setattr("app.application.get_config", lambda: first_config)
    first_app = setup_fastapi()
    monkeypatch.setattr("app.application.get_config", lambda: second_config)
    second_app = setup_fastapi()

    endpoint = "/saml/decrypt"
    with (
        TestClient(first_app) as first_client,
        TestClient(second_app) as second_client,
    ):
        first_payload = {"saml_response": message(first_bundle)}
        second_payload = {"saml_response": message(second_bundle)}
        assert first_client.post(endpoint, json=first_payload).status_code == 200
        assert second_client.post(endpoint, json=first_payload).status_code == 200
        rejected = second_client.post(endpoint, json=second_payload)
        assert rejected.status_code == 400
        assert rejected.json() == {"error": "invalid_saml_response"}

    assert inject.instance(Config) is first_config
    service = get_saml_service()
    assert service is not None
    assert service.config is first_bundle.config
    assert len(loaded) == 1
    init_context.assert_called_once()
    loaded_config, material = loaded[0]
    assert loaded_config is first_bundle.config
    assert service.material is material


def test_disabled_app_binds_no_saml_service(
    monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture
) -> None:
    def unexpected_load(_: ConfigSaml) -> SamlMaterial:
        pytest.fail("Disabled SAML must not load material")

    monkeypatch.setattr("app.container.load_material", unexpected_load)
    init_context = mocker.spy(SecurityContext, "__init__")
    app = setup_fastapi()
    client = TestClient(app)
    assert get_saml_service() is None
    assert not hasattr(app.state, "container")
    assert not hasattr(app.state, "saml_service")

    invalid = client.post("/saml/decrypt", json={})
    assert invalid.status_code == 422
    (detail,) = invalid.json()["detail"]
    assert detail["type"] == "missing"
    assert detail["loc"] == ["body", "saml_response"]

    unavailable = client.post("/saml/decrypt", json={"saml_response": "synthetic"})
    assert unavailable.status_code == 503
    assert unavailable.json() == {"error": "saml_unavailable"}
    init_context.assert_not_called()


def test_validation_context_failure_prevents_startup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = make_bundle(tmp_path)
    config = get_config().model_copy(update={"saml": bundle.config})
    monkeypatch.setattr("app.application.get_config", lambda: config)

    def fail_initialization(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("Synthetic PySAML2 initialization failure")

    monkeypatch.setattr(SecurityContext, "__init__", fail_initialization)
    with pytest.raises(
        RuntimeError, match="^Synthetic PySAML2 initialization failure$"
    ):
        setup_fastapi()

    assert inject.get_injector() is None


def test_startup_rejects_an_unrelated_injector() -> None:
    unrelated = inject.configure()

    with pytest.raises(RuntimeError, match="injector configured by another component"):
        setup_fastapi()

    assert inject.get_injector() is unrelated
