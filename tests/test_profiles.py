import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_install_profile_matrix_is_valid_and_has_expected_defaults() -> None:
    manifest = json.loads((ROOT / "config" / "profiles.json").read_text(encoding="utf-8"))

    assert manifest["schema_version"] == 1
    assert manifest["default_profile"] == "full"
    assert manifest["profiles"] == {
        "full": ["amneziawg", "hysteria2", "mtproto"],
        "hysteria": ["hysteria2"],
        "amnezia": ["amneziawg"],
        "mtproto": ["mtproto"],
    }
    assert manifest["optional_components"] == {
        "hysteria": ["mtproto"],
        "amnezia": ["mtproto"],
    }
