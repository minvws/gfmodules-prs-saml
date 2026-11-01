import builtins
import io
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.application import setup_fastapi
from app.config import get_config, set_config
from tests.saml_helpers import make_bundle

VERSION_JSON_CONTENT = '{"version": "v0.0.0", "git_ref": "0000000000000000000000000"}'


def _mock_open_version_json(monkeypatch: pytest.MonkeyPatch) -> None:
    real_open = builtins.open

    def fake_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        if str(file).endswith("version.json"):
            return io.StringIO(VERSION_JSON_CONTENT)
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", fake_open)


def test_index_shows_banner_and_version(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mock_open_version_json(monkeypatch)

    response = client.get("/")
    assert response.status_code == 200
    assert "PRS-SAML" in response.text or "Version" in response.text


def test_version_json(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _mock_open_version_json(monkeypatch)

    response = client.get("/version.json")
    assert response.status_code == 200
    body = response.json()
    assert body["version"] == "v0.0.0"
    assert body["features"] == []


@pytest.mark.parametrize(
    ("first_enabled", "expected_ids", "decrypt_status"),
    [(False, [], 503), (True, ["saml_decrypt"], 400)],
    ids=["disabled-first", "enabled-first"],
)
def test_version_json_reports_the_initialized_saml_feature(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    first_enabled: bool,
    expected_ids: list[str],
    decrypt_status: int,
) -> None:
    _mock_open_version_json(monkeypatch)
    disabled = get_config()
    enabled = disabled.model_copy(update={"saml": make_bundle(tmp_path).config})
    first, replacement = (enabled, disabled) if first_enabled else (disabled, enabled)

    set_config(first)
    setup_fastapi()
    set_config(replacement)
    with TestClient(setup_fastapi()) as client:
        version = client.get("/version.json")
        decrypt = client.post("/saml/decrypt", json={"saml_response": "synthetic"})

    assert version.status_code == 200
    assert [feature["id"] for feature in version.json()["features"]] == expected_ids
    assert decrypt.status_code == decrypt_status


def test_health(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
