import importlib
import json
from pathlib import Path
import pandas as pd
import pytest


@pytest.fixture
def validator_mod():
    return importlib.import_module("src.offboarding.validator")


def test_classify_verified(validator_mod):
    status, _ = validator_mod.classify_verification_state(
        action_status="Completed",
        after_status="Disabled",
        evidence_ref="cloud_permissions.csv:ACD001",
        snapshot_matched=True,
        duplicate_match=False,
    )
    assert status == "Verified"


def test_classify_failed_still_active(validator_mod):
    status, _ = validator_mod.classify_verification_state(
        action_status="Completed",
        after_status="Active",
        evidence_ref="cloud_permissions.csv:ACD002",
        snapshot_matched=True,
        duplicate_match=False,
    )
    assert status != "Verified"


def test_classify_pending_requested(validator_mod):
    status, _ = validator_mod.classify_verification_state(
        action_status="Requested",
        after_status="Active",
        evidence_ref="",
        snapshot_matched=True,
        duplicate_match=False,
    )
    assert status != "Verified"


def test_classify_unknown_unmatched_snapshot(validator_mod):
    status, _ = validator_mod.classify_verification_state(
        action_status="Completed",
        after_status="",
        evidence_ref="",
        snapshot_matched=False,
        duplicate_match=False,
    )
    assert status != "Verified"


def test_classify_malformed_or_missing_evidence(validator_mod):
    status, _ = validator_mod.classify_verification_state(
        action_status="Completed",
        after_status="Disabled",
        evidence_ref="",
        snapshot_matched=True,
        duplicate_match=False,
    )
    assert status != "Verified"


def test_classify_duplicate_match_not_verified(validator_mod):
    status, _ = validator_mod.classify_verification_state(
        action_status="Completed",
        after_status="Disabled",
        evidence_ref="application_access.csv:AAP021",
        snapshot_matched=True,
        duplicate_match=True,
    )
    assert status != "Verified"


def test_verification_report_matches_updated_access_timestamps():
    upd_path = Path("data/updated_access.csv")
    ver_path = Path("outputs/verification_report.csv")
    if not (upd_path.exists() and ver_path.exists()):
        pytest.skip("Generated CSV artifacts not present")

    upd = pd.read_csv(upd_path, dtype=str).fillna("")
    ver = pd.read_csv(ver_path, dtype=str).fillna("")

    merged = ver.merge(
        upd[["access_id", "revocation_timestamp"]],
        on="access_id",
        how="left",
        suffixes=("_ver", "_upd"),
    )
    mismatches = merged[
        merged["revocation_timestamp_ver"].str.strip()
        != merged["revocation_timestamp_upd"].str.strip()
    ]
    assert mismatches.empty, f"Timestamp mismatches found:\n{mismatches}"


def test_remediation_actions_json_integrity():
    rem_path = Path("outputs/remediation_actions.json")
    if not rem_path.exists():
        pytest.skip("remediation_actions.json not present")

    data = json.loads(rem_path.read_text(encoding="utf-8"))
    assert isinstance(data.get("actions"), list)
    assert data.get("total_requests") == len(data["actions"])
