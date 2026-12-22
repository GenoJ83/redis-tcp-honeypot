"""Unit tests for MITRE ATT&CK Navigator layer generator."""
from __future__ import annotations

from src.threat_intel.attack_navigator import build_attack_layer


def test_builds_valid_attack_navigator_v45_layer() -> None:
    layer = build_attack_layer(['T1105', 'T1053.003', 'T1059', 'T1485'] + ['T1105', 'T1105'])
    assert layer["versions"]["layer"] == "4.5"
    assert layer["domain"] == "enterprise-attack"
    by_id = {t["techniqueID"]: t for t in layer["techniques"]}
    assert by_id['T1105']["score"] == 3
    assert by_id['T1105']["color"] == "#dc2626"
