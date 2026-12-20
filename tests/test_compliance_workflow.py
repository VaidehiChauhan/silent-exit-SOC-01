
import json
import sys
from pathlib import Path

import pandas as pd

# Make the project's src/ directory available during pytest collection.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
sys.path.insert(0, str(SRC_DIR))

import assurance.compliance_engine as engine


def test_complete_compliance_workflow(tmp_path, monkeypatch):

    # Create a temporary project structure.
    data_dir = tmp_path / "data"
    outputs_dir = tmp_path / "outputs"
    config_dir = tmp_path / "config"

    data_dir.mkdir()
    outputs_dir.mkdir()
    config_dir.mkdir()

    # 1. Synthetic HR input.
    hr = pd.DataFrame([{
        "employee_id": "EMP-TEST-001",
        "employment_status": "Terminated",
        "end_timestamp": "2026-12-18T10:00:00+00:00"
    }])

    hr.to_csv(data_dir / "hr_records.csv", index=False)

    # 2. Synthetic risk report from Member 2.
    risk = pd.DataFrame([{
        "finding_id": "F-TEST-001",
        "employee_id": "EMP-TEST-001",
        "account_id": "ACC-TEST-001",
        "access_id": "ACC-TEST-001",
        "access_type": "cloud_permission",
        "resource": "Test cloud resource",
        "privilege": "admin",
        "sensitivity": "high",
        "identity_status": "terminated",
        "access_status": "active",
        "finding_type": "residual_access",
        "evidence_ref": "test_evidence",
        "snapshot_id": "TEST-SNAPSHOT",
        "risk_score": "90",
        "risk_level": "Critical",
        "risk_factors": "Admin access",
        "risk_rationale": "Synthetic test",
        "recommended_action": "Remove access",
        "review_required": "False",
        "assessment_timestamp": "2026-12-18T10:00:00+00:00"
    }])

    risk.to_csv(outputs_dir / "risk_report.csv", index=False)

    # 3. Synthetic updated access input from Member 3.
    updated = pd.DataFrame([{
        "access_id": "ACC-TEST-001",
        "access_status": "Disabled",
        "snapshot_id": "TEST-SNAPSHOT",
        "observed_timestamp": "2026-12-18T11:05:00+00:00",
        "revocation_timestamp": "2026-12-18T11:00:00+00:00",
        "evidence_ref": "TEST-EVIDENCE-001"
    }])

    updated.to_csv(
        outputs_dir / "updated_access.csv",
        index=False
    )

    # 4. Synthetic verification input from Member 3.
    verification = pd.DataFrame([{
        "finding_id": "F-TEST-001",
        "access_id": "ACC-TEST-001",
        "before_status": "Active",
        "after_status": "Disabled",
        "verification_status": "Verified",
        "verification_timestamp": "2026-12-18T11:10:00+00:00",
        "revocation_timestamp": "2026-12-18T11:00:00+00:00",
        "approval_ref": "TEST-APPROVAL-001",
        "evidence_ref": "TEST-EVIDENCE-001",
        "reason": "Synthetic verification"
    }])

    verification.to_csv(
        outputs_dir / "verification_report.csv",
        index=False
    )

    # 5. Synthetic risk-based policy.
    policies = {
        "policies": [{
            "policy_id": "TEST-CLOUD-CRITICAL",
            "access_type": "cloud_permission",
            "risk_level": "Critical",
            "deadline_hours": 2,
            "approval_required": True,
            "evidence_required": True
        }]
    }

    policy_file = config_dir / "offboarding_policy.json"

    policy_file.write_text(
        json.dumps(policies, indent=4),
        encoding="utf-8"
    )

    # Point the engine to temporary test files.
    monkeypatch.setattr(
        engine, "PROJECT_ROOT", tmp_path
    )

    monkeypatch.setattr(
        engine, "HR_FILE", data_dir / "hr_records.csv"
    )

    monkeypatch.setattr(
        engine, "RISK_FILE", outputs_dir / "risk_report.csv"
    )

    monkeypatch.setattr(
        engine, "UPDATED_ACCESS_FILE",
        outputs_dir / "updated_access.csv"
    )

    monkeypatch.setattr(
        engine, "VERIFICATION_FILE",
        outputs_dir / "verification_report.csv"
    )

    monkeypatch.setattr(
        engine, "POLICY_FILE", policy_file
    )

    monkeypatch.setattr(
        engine, "COMPLIANCE_OUTPUT",
        outputs_dir / "compliance_report.csv"
    )

    monkeypatch.setattr(
        engine, "AUDIT_OUTPUT",
        outputs_dir / "audit_trail.json"
    )

    # Run the complete compliance program.
    engine.main()

    # Check that both output files were generated.
    compliance_file = outputs_dir / "compliance_report.csv"
    audit_file = outputs_dir / "audit_trail.json"

    assert compliance_file.exists()
    assert audit_file.exists()

    # Check the compliance report.
    report = pd.read_csv(compliance_file)

    assert len(report) == 1
    assert report.loc[0, "finding_id"] == "F-TEST-001"
    assert report.loc[0, "access_id"] == "ACC-TEST-001"
    assert report.loc[0, "compliance_status"] == "Compliant"

    # Check the audit trail.
    audit = json.loads(
        audit_file.read_text(encoding="utf-8")
    )

    assert audit["project"] == "The Silent Exit"
    assert audit["total_records"] == 1
    assert audit["records"][0]["finding_id"] == "F-TEST-001"
    assert audit["records"][0]["verification_status"] == "Verified"
