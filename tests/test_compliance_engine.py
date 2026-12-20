
import sys
from pathlib import Path
from datetime import datetime, timezone, timedelta

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from assurance.compliance_engine import assess_finding


def run_assessment(
    revocation_hours=1,
    approval_ref="APPROVAL-001",
    evidence_ref="EVIDENCE-001",
    verification_status="Verified",
    risk_level="Critical",
    access_type="cloud_permission",
    include_employee=True,
    include_termination=True,
    include_verification=True,
    updated_status="Disabled",
    after_status="Disabled",
    updated_revocation=True,
    verification_revocation=True,
    conflicting_timestamps=False,
):
    termination_time = datetime(2026, 12, 18, 10, 0, tzinfo=timezone.utc)
    revocation_time = termination_time + timedelta(hours=revocation_hours)
    verification_time = revocation_time

    if conflicting_timestamps:
        verification_time += timedelta(minutes=5)

    finding = pd.Series({
        "finding_id": "F-TEST-001",
        "employee_id": "EMP-TEST-001",
        "access_id": "ACC-TEST-001",
        "access_type": access_type,
        "risk_level": risk_level,
        "risk_score": 90,
        "review_required": False,
    })

    hr_lookup = {}
    if include_employee:
        hr_lookup["EMP-TEST-001"] = pd.Series({
            "employee_id": "EMP-TEST-001",
            "employment_status": "Terminated",
            "end_timestamp": (
                termination_time.isoformat() if include_termination else ""
            ),
        })

    updated_lookup = {
        "ACC-TEST-001": pd.Series({
            "access_id": "ACC-TEST-001",
            "access_status": updated_status,
            "observed_timestamp": (
                revocation_time + timedelta(minutes=5)
            ).isoformat(),
            "revocation_timestamp": (
                revocation_time.isoformat() if updated_revocation else ""
            ),
            "evidence_ref": evidence_ref,
        })
    }

    verification_lookup = {}
    if include_verification:
        verification_lookup[("F-TEST-001", "ACC-TEST-001")] = pd.Series({
            "finding_id": "F-TEST-001",
            "access_id": "ACC-TEST-001",
            "before_status": "Active",
            "after_status": after_status,
            "verification_status": verification_status,
            "verification_timestamp": (
                verification_time + timedelta(minutes=10)
            ).isoformat(),
            "revocation_timestamp": (
                verification_time.isoformat()
                if verification_revocation else ""
            ),
            "approval_ref": approval_ref,
            "evidence_ref": evidence_ref,
        })

    policy = {
        "policy_id": "TEST-CLOUD-CRITICAL",
        "access_type": "cloud_permission",
        "risk_level": "Critical",
        "deadline_hours": 2,
        "approval_required": True,
        "evidence_required": True,
    }

    policies = {
        ("cloud_permission", "critical"): policy
    }

    # assess_finding returns two values:
    # the compliance result and its audit record.
    result, audit_record = assess_finding(
        finding,
        hr_lookup,
        updated_lookup,
        verification_lookup,
        policies,
    )

    return result, audit_record


# Original compliance tests

def test_revocation_within_deadline_is_compliant():
    result, _ = run_assessment(revocation_hours=1)
    assert result["compliance_status"] == "Compliant"


def test_revocation_after_deadline_is_violation():
    result, _ = run_assessment(revocation_hours=3)
    assert result["compliance_status"] == "Violation"


def test_missing_approval_requires_review():
    result, _ = run_assessment(approval_ref="")
    assert result["compliance_status"] == "Review"


def test_missing_evidence_requires_review():
    result, _ = run_assessment(evidence_ref="")
    assert result["compliance_status"] == "Review"


def test_failed_verification_is_violation():
    result, _ = run_assessment(verification_status="Failed")
    assert result["compliance_status"] == "Violation"


def test_unknown_risk_requires_review():
    result, _ = run_assessment(risk_level="Unknown")
    assert result["compliance_status"] == "Review"


def test_missing_employee_requires_review():
    result, _ = run_assessment(include_employee=False)
    assert result["compliance_status"] == "Review"


def test_missing_termination_timestamp_requires_review():
    result, _ = run_assessment(include_termination=False)
    assert result["compliance_status"] == "Review"


def test_missing_verification_requires_review():
    result, _ = run_assessment(include_verification=False)
    assert result["compliance_status"] == "Review"


def test_missing_policy_requires_review():
    result, _ = run_assessment(access_type="vpn")
    assert result["compliance_status"] == "Review"


def test_pending_verification_requires_review():
    result, _ = run_assessment(verification_status="Pending")
    assert result["compliance_status"] == "Review"


def test_unknown_verification_requires_review():
    result, _ = run_assessment(verification_status="Unknown")
    assert result["compliance_status"] == "Review"


# Evidence-integrity tests

def test_conflicting_revocation_timestamps_require_review():
    result, _ = run_assessment(conflicting_timestamps=True)
    assert result["compliance_status"] == "Review"


def test_updated_access_still_active_is_violation():
    result, _ = run_assessment(updated_status="Active")
    assert result["compliance_status"] == "Violation"


def test_verification_still_active_is_violation():
    result, _ = run_assessment(after_status="Active")
    assert result["compliance_status"] == "Violation"


def test_unknown_updated_access_status_requires_review():
    result, _ = run_assessment(updated_status="Unknown")
    assert result["compliance_status"] == "Review"


def test_unknown_verification_after_status_requires_review():
    result, _ = run_assessment(after_status="Unknown")
    assert result["compliance_status"] == "Review"


def test_missing_updated_access_revocation_requires_review():
    result, _ = run_assessment(updated_revocation=False)
    assert result["compliance_status"] == "Review"


def test_missing_verification_revocation_requires_review():
    result, _ = run_assessment(verification_revocation=False)
    assert result["compliance_status"] == "Review"


# Manual approval review tests

def test_missing_required_approval_is_explicit_manual_review():
    result, _ = run_assessment(approval_ref="")
    assert result["verification_status"] == "Verified"
    assert result["manual_review_required"] is True
    assert "approval" in result["manual_review_reason"].lower()


def test_missing_approval_does_not_hide_deadline_violation():
    result, _ = run_assessment(approval_ref="", revocation_hours=3)
    assert result["verification_status"] == "Verified"
    assert result["manual_review_required"] is True
    assert result["compliance_status"] == "Violation"
