import json
from pathlib import Path
from datetime import datetime, timezone, timedelta

import pandas as pd


# ============================================================
# 1. PROJECT PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

HR_FILE = PROJECT_ROOT / "data" / "hr_records.csv"
RISK_FILE = PROJECT_ROOT / "outputs" / "risk_report.csv"
UPDATED_ACCESS_FILE = PROJECT_ROOT / "data" / "updated_access.csv"
VERIFICATION_FILE = PROJECT_ROOT / "outputs" / "verification_report.csv"
POLICY_FILE = PROJECT_ROOT / "config" / "offboarding_policy.json"

COMPLIANCE_OUTPUT = PROJECT_ROOT / "outputs" / "compliance_report.csv"
AUDIT_OUTPUT = PROJECT_ROOT / "outputs" / "audit_trail.json"


# ============================================================
# 2. GENERAL HELPERS
# ============================================================

def clean(value):
    if value is None or pd.isna(value):
        return ""
    return str(value).strip()


def parse_time(value):
    value = clean(value)
    if not value:
        return None

    try:
        return pd.to_datetime(
            value, utc=True, errors="raise"
        ).to_pydatetime()
    except (ValueError, TypeError):
        return None


def iso_time(value):
    return value.isoformat() if value else ""


def is_true(value):
    return clean(value).lower() in {"true", "yes", "1"}


def load_csv(path, required_columns, filename):
    if not path.exists():
        raise FileNotFoundError(f"Required file not found: {path}")

    df = pd.read_csv(path, dtype=str).fillna("")

    missing = [
        column for column in required_columns
        if column not in df.columns
    ]

    if missing:
        raise ValueError(
            f"{filename} is missing columns: {missing}"
        )

    return df


# ============================================================
# 3. POLICY LOADING
# ============================================================

def load_policies():
    if not POLICY_FILE.exists():
        raise FileNotFoundError(
            f"Policy file not found: {POLICY_FILE}"
        )

    with open(POLICY_FILE, "r", encoding="utf-8") as file:
        data = json.load(file)

    policy_list = data.get("policies")

    if not isinstance(policy_list, list) or not policy_list:
        raise ValueError(
            "Policy file must contain a non-empty policies list."
        )

    lookup = {}

    required_fields = [
        "policy_id",
        "access_type",
        "risk_level",
        "deadline_hours",
        "approval_required",
        "evidence_required"
    ]

    for policy in policy_list:
        for field in required_fields:
            if field not in policy:
                raise ValueError(
                    f"Policy missing field: {field}"
                )

        try:
            deadline_hours = float(policy["deadline_hours"])
        except (TypeError, ValueError):
            raise ValueError(
                f"Invalid deadline in {policy['policy_id']}"
            )

        if deadline_hours < 0:
            raise ValueError(
                f"Negative deadline in {policy['policy_id']}"
            )

        if not isinstance(policy["approval_required"], bool):
            raise ValueError(
                f"Invalid approval_required in {policy['policy_id']}"
            )

        if not isinstance(policy["evidence_required"], bool):
            raise ValueError(
                f"Invalid evidence_required in {policy['policy_id']}"
            )

        key = (
            clean(policy["access_type"]).lower(),
            clean(policy["risk_level"]).lower()
        )

        if key in lookup:
            raise ValueError(
                f"Duplicate policy combination: {key}"
            )

        lookup[key] = policy

    return lookup


# ============================================================
# 4. ASSESS ONE FINDING
# ============================================================

def assess_finding(
    finding,
    hr_lookup,
    updated_lookup,
    verification_lookup,
    policies
):
    finding_id = clean(finding.get("finding_id", ""))
    employee_id = clean(finding.get("employee_id", ""))
    access_id = clean(finding.get("access_id", ""))

    access_type = clean(
        finding.get("access_type", "")
    ).lower()

    risk_level = clean(
        finding.get("risk_level", "")
    ).lower()

    snapshot_id = clean(
        finding.get("snapshot_id", "")
    )

    reasons = []
    issues = []

    # Track manual review separately from compliance outcome.
    manual_review_required = False
    manual_review_reasons = []

    # --------------------------------------------------------
    # A. MEMBER 2 RISK INFORMATION
    # --------------------------------------------------------

    risk_review_required = is_true(
        finding.get("review_required", "False")
    )

    if risk_review_required:
        review_reason = (
            "Member 2 flagged this finding for manual review."
        )
        reasons.append(review_reason)
        issues.append("Review")
        manual_review_required = True
        manual_review_reasons.append(review_reason)

    # --------------------------------------------------------
    # B. APPLICABLE POLICY
    # --------------------------------------------------------

    policy = policies.get((access_type, risk_level))

    if policy is None:
        reasons.append(
            "No matching policy found for this access type and risk level."
        )
        issues.append("Review")

    # --------------------------------------------------------
    # C. HR RECORD
    # --------------------------------------------------------

    employee = hr_lookup.get(employee_id)
    termination_time = None

    if employee is None:
        reasons.append("Employee record not found in HR records.")
        issues.append("Review")
    else:
        employment_status = clean(
            employee.get("employment_status", "")
        ).lower()

        if employment_status not in {"terminated", "expired"}:
            reasons.append(
                "Employee is not marked Terminated or Expired in HR."
            )
            issues.append("Review")

        termination_time = parse_time(
            employee.get("end_timestamp", "")
        )

        if termination_time is None:
            reasons.append(
                "HR termination/expiry timestamp is missing or invalid."
            )
            issues.append("Review")

    # --------------------------------------------------------
    # D. POLICY DEADLINE
    # --------------------------------------------------------

    deadline = None

    if policy is not None and termination_time is not None:
        deadline = termination_time + timedelta(
            hours=float(policy["deadline_hours"])
        )

    # --------------------------------------------------------
    # E. VERIFICATION REPORT
    # --------------------------------------------------------

    verification = verification_lookup.get(
        (finding_id, access_id)
    )

    verification_status = "Unknown"
    verification_timestamp = None
    verification_revocation_time = None

    before_status = ""
    after_status = ""
    approval_ref = ""
    verification_evidence = ""
    verification_reason = ""

    if verification is None:
        reasons.append(
            "Matching Member 3 verification record is missing."
        )
        issues.append("Review")
    else:
        verification_status = clean(
            verification.get("verification_status", "")
        ) or "Unknown"

        before_status = clean(
            verification.get("before_status", "")
        )

        after_status = clean(
            verification.get("after_status", "")
        )

        verification_timestamp = parse_time(
            verification.get("verification_timestamp", "")
        )

        verification_revocation_time = parse_time(
            verification.get("revocation_timestamp", "")
        )

        approval_ref = clean(
            verification.get("approval_ref", "")
        )

        verification_evidence = clean(
            verification.get("evidence_ref", "")
        )

        verification_reason = clean(
            verification.get("reason", "")
        )

        status = verification_status.lower()

        if status == "failed":
            reasons.append(
                "Member 3 reported Failed verification."
            )
            issues.append("Violation")
        elif status != "verified":
            reasons.append(
                "Verification is Pending or Unknown."
            )
            issues.append("Review")

        if verification_timestamp is None:
            reasons.append(
                "Verification timestamp is missing or invalid."
            )
            issues.append("Review")

        # A successful verification must explicitly confirm Disabled.
        if after_status.lower() == "active":
            reasons.append(
                "Verification report shows access is still Active."
            )
            issues.append("Violation")
        elif after_status.lower() != "disabled":
            reasons.append(
                "Verification report does not confirm Disabled status."
            )
            issues.append("Review")

    # --------------------------------------------------------
    # F. UPDATED ACCESS RECORD
    # --------------------------------------------------------

    updated = updated_lookup.get(access_id)

    observed_status = ""
    observed_timestamp = None
    updated_revocation_time = None
    updated_evidence = ""
    updated_snapshot_id = ""

    if updated is None:
        reasons.append(
            "Matching updated access record is missing."
        )
        issues.append("Review")
    else:
        observed_status = clean(
            updated.get("access_status", "")
        )

        observed_timestamp = parse_time(
            updated.get("observed_timestamp", "")
        )

        updated_revocation_time = parse_time(
            updated.get("revocation_timestamp", "")
        )

        updated_evidence = clean(
            updated.get("evidence_ref", "")
        )

        updated_snapshot_id = clean(
            updated.get("snapshot_id", "")
        )

        if observed_status.lower() == "active":
            reasons.append(
                "Updated access record shows access is still Active."
            )
            issues.append("Violation")
        elif observed_status.lower() != "disabled":
            reasons.append(
                "Updated access record does not confirm Disabled status."
            )
            issues.append("Review")

        if observed_timestamp is None:
            reasons.append(
                "Updated access observation timestamp is missing or invalid."
            )
            issues.append("Review")

    # --------------------------------------------------------
    # G. REVOCATION TIMESTAMP VALIDATION
    # --------------------------------------------------------

    # updated_access.csv is the authoritative record of the
    # simulated Active -> Disabled transition.

    revocation_timestamp = updated_revocation_time

    if updated_revocation_time is None:
        reasons.append(
            "Authoritative revocation timestamp is missing or invalid "
            "in updated_access.csv."
        )
        issues.append("Review")

    if verification_revocation_time is None:
        reasons.append(
            "Verification report revocation timestamp is missing or invalid."
        )
        issues.append("Review")

    if (
        updated_revocation_time is not None
        and verification_revocation_time is not None
        and updated_revocation_time != verification_revocation_time
    ):
        reasons.append(
            "Revocation timestamps conflict between updated_access.csv "
            "and verification_report.csv."
        )
        issues.append("Review")

    # --------------------------------------------------------
    # H. POLICY DEADLINE CHECK
    # --------------------------------------------------------

    if revocation_timestamp is not None and deadline is not None:
        if revocation_timestamp > deadline:
            reasons.append(
                "Access revocation occurred after the policy deadline."
            )
            issues.append("Violation")
        else:
            reasons.append(
                "Access revocation occurred within the policy deadline."
            )

    # --------------------------------------------------------
    # I. APPROVAL CHECK
    # --------------------------------------------------------

    if policy is not None and policy["approval_required"]:
        if not approval_ref:
            approval_reason = (
                "Required approval reference is missing; "
                "manual review is required."
            )
            reasons.append(approval_reason)
            issues.append("Review")
            manual_review_required = True
            manual_review_reasons.append(approval_reason)

    # --------------------------------------------------------
    # J. EVIDENCE CHECK
    # --------------------------------------------------------

    if policy is not None and policy["evidence_required"]:
        if not verification_evidence and not updated_evidence:
            reasons.append(
                "Required evidence reference is missing."
            )
            issues.append("Review")

    # --------------------------------------------------------
    # K. DELAY CALCULATION
    # --------------------------------------------------------

    delay = ""

    if revocation_timestamp is not None and deadline is not None:
        delay = round(
            (
                revocation_timestamp - deadline
            ).total_seconds() / 3600,
            2
        )

    # Negative delay = before deadline.
    # Zero delay = exactly at deadline.
    # Positive delay = after deadline.

    # --------------------------------------------------------
    # L. FINAL COMPLIANCE DECISION
    # --------------------------------------------------------

    if "Violation" in issues:
        compliance_status = "Violation"
    elif "Review" in issues:
        compliance_status = "Review"
    else:
        compliance_status = "Compliant"

    if not reasons:
        reasons.append(
            "All applicable policy requirements were satisfied."
        )

    # --------------------------------------------------------
    # M. COMPLIANCE REPORT RECORD
    # --------------------------------------------------------

    result = {
        "policy_id": policy["policy_id"] if policy else "",
        "deadline": iso_time(deadline),
        "actual_revocation_time": iso_time(revocation_timestamp),
        "delay": delay,
        "verification_status": verification_status,
        "manual_review_required": manual_review_required,
        "manual_review_reason": " ".join(manual_review_reasons),
        "compliance_status": compliance_status,
        "reason": " ".join(reasons),
        "finding_id": finding_id,
        "access_id": access_id,
        "employee_id": employee_id,
        "snapshot_id": snapshot_id,
        "assessment_timestamp": datetime.now(
            timezone.utc
        ).isoformat()
    }

    # --------------------------------------------------------
    # N. AUDIT TRAIL RECORD
    # --------------------------------------------------------

    audit_record = {
        "finding_id": finding_id,
        "employee_id": employee_id,
        "account_id": clean(finding.get("account_id", "")),
        "access_id": access_id,
        "access_type": clean(finding.get("access_type", "")),
        "resource": clean(finding.get("resource", "")),
        "privilege": clean(finding.get("privilege", "")),
        "sensitivity": clean(finding.get("sensitivity", "")),
        "identity_status": clean(finding.get("identity_status", "")),
        "access_status": clean(finding.get("access_status", "")),
        "finding_type": clean(finding.get("finding_type", "")),
        "source_evidence_ref": clean(finding.get("evidence_ref", "")),
        "source_snapshot_id": snapshot_id,
        "risk_score": clean(finding.get("risk_score", "")),
        "risk_level": clean(finding.get("risk_level", "")),
        "risk_factors": clean(finding.get("risk_factors", "")),
        "risk_rationale": clean(finding.get("risk_rationale", "")),
        "recommended_action": clean(
            finding.get("recommended_action", "")
        ),
        "risk_review_required": risk_review_required,
        "policy_id": policy["policy_id"] if policy else None,
        "policy_deadline_hours": (
            policy["deadline_hours"] if policy else None
        ),
        "deadline": iso_time(deadline),
        "approval_required": (
            policy["approval_required"] if policy else None
        ),
        "evidence_required": (
            policy["evidence_required"] if policy else None
        ),
        "before_status": before_status,
        "after_status": after_status,
        "verification_status": verification_status,
        "verification_timestamp": iso_time(verification_timestamp),
        "verification_reason": verification_reason,
        "verification_revocation_timestamp": iso_time(
            verification_revocation_time
        ),
        "updated_access_revocation_timestamp": iso_time(
            updated_revocation_time
        ),
        "revocation_timestamp": iso_time(revocation_timestamp),
        "approval_ref": approval_ref,
        "manual_review_required": manual_review_required,
        "manual_review_reasons": manual_review_reasons,
        "verification_evidence_ref": verification_evidence,
        "updated_access_evidence_ref": updated_evidence,
        "updated_access_snapshot_id": updated_snapshot_id,
        "observed_access_status": observed_status,
        "observed_timestamp": iso_time(observed_timestamp),
        "compliance_status": compliance_status,
        "compliance_reasons": reasons
    }

    return result, audit_record


# ============================================================
# 5. LOAD PROJECT INPUTS
# ============================================================

def load_project_data():
    print("Loading project input files...")

    hr = load_csv(
        HR_FILE,
        ["employee_id", "employment_status", "end_timestamp"],
        "hr_records.csv"
    )

    risk = load_csv(
        RISK_FILE,
        [
            "finding_id", "employee_id", "access_id",
            "access_type", "risk_level", "risk_score"
        ],
        "risk_report.csv"
    )

    updated = load_csv(
        UPDATED_ACCESS_FILE,
        [
            "access_id", "access_status", "observed_timestamp",
            "revocation_timestamp", "evidence_ref"
        ],
        "updated_access.csv"
    )

    verification = load_csv(
        VERIFICATION_FILE,
        [
            "finding_id", "access_id", "before_status",
            "after_status", "verification_status",
            "verification_timestamp", "revocation_timestamp",
            "approval_ref", "evidence_ref", "reason"
        ],
        "verification_report.csv"
    )

    policies = load_policies()

    print("Input files loaded successfully.")

    return hr, risk, updated, verification, policies


# ============================================================
# 6. BUILD LOOKUPS
# ============================================================

def build_lookups(hr, updated, verification):
    hr_lookup = {}
    updated_lookup = {}
    verification_lookup = {}

    for _, row in hr.iterrows():
        key = clean(row["employee_id"])

        if not key or key in hr_lookup:
            raise ValueError(
                f"Missing or duplicate HR employee ID: {key}"
            )

        hr_lookup[key] = row

    for _, row in updated.iterrows():
        key = clean(row["access_id"])

        if not key or key in updated_lookup:
            raise ValueError(
                f"Missing or duplicate updated access ID: {key}"
            )

        updated_lookup[key] = row

    for _, row in verification.iterrows():
        key = (
            clean(row["finding_id"]),
            clean(row["access_id"])
        )

        if not key[0] or not key[1] or key in verification_lookup:
            raise ValueError(
                f"Missing or duplicate verification key: {key}"
            )

        verification_lookup[key] = row

    return hr_lookup, updated_lookup, verification_lookup


# ============================================================
# 7. MAIN WORKFLOW
# ============================================================

def main():
    print("\n======================================")
    print(" THE SILENT EXIT - COMPLIANCE ENGINE")
    print("======================================\n")

    hr, risk, updated, verification, policies = load_project_data()

    (
        hr_lookup,
        updated_lookup,
        verification_lookup
    ) = build_lookups(hr, updated, verification)

    compliance_results = []
    audit_records = []

    print("\nAssessing compliance findings...")

    for _, finding in risk.iterrows():
        result, audit_record = assess_finding(
            finding,
            hr_lookup,
            updated_lookup,
            verification_lookup,
            policies
        )

        compliance_results.append(result)
        audit_records.append(audit_record)

    assessment_timestamp = datetime.now(
        timezone.utc
    ).isoformat()

    compliance_df = pd.DataFrame(compliance_results)

    compliance_columns = [
        "policy_id",
        "deadline",
        "actual_revocation_time",
        "delay",
        "verification_status",
        "manual_review_required",
        "manual_review_reason",
        "compliance_status",
        "reason",
        "finding_id",
        "access_id",
        "employee_id",
        "snapshot_id",
        "assessment_timestamp"
    ]

    compliance_df = compliance_df[compliance_columns]

    audit_data = {
        "project": "The Silent Exit",
        "assessment_type": "Simulated compliance assessment",
        "assessment_timestamp": assessment_timestamp,
        "total_records": len(audit_records),
        "records": audit_records
    }

    COMPLIANCE_OUTPUT.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    compliance_df.to_csv(
        COMPLIANCE_OUTPUT,
        index=False
    )

    with open(AUDIT_OUTPUT, "w", encoding="utf-8") as file:
        json.dump(
            audit_data,
            file,
            indent=4,
            ensure_ascii=False
        )

    print("\nCompliance assessment completed.")
    print("\nCompliance summary:")

    if not compliance_df.empty:
        print(
            compliance_df["compliance_status"]
            .value_counts()
            .to_string()
        )

    manual_review_count = int(
        compliance_df["manual_review_required"].astype(str).str.lower().isin(
            {"true", "1", "yes"}
        ).sum()
    )
    print(f"\nFindings requiring manual approval review: {manual_review_count}")

    print("\nGenerated files:")
    print(COMPLIANCE_OUTPUT)
    print(AUDIT_OUTPUT)

    print("\nSimulation only. No real access was revoked.")


if __name__ == "__main__":
    main()