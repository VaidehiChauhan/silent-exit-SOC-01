import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
import pandas as pd

DISABLED_STATES = {"disabled", "revoked", "inactive"}
ACTIVE_STATES = {"active", "enabled"}
CLAIMED_DONE_STATES = {"completed", "approved", "revoked", "disabled"}


def get_project_paths():
    """Return the project folders and required file paths."""
    project_root = Path(__file__).resolve().parents[2]
    return {
        "root": project_root,
        "outputs": project_root / "outputs",
        "risk_report": project_root / "outputs" / "risk_report.csv",
        "updated_access": project_root / "data" / "updated_access.csv",
        "actions": project_root / "outputs" / "remediation_actions.json",
        "verification": project_root / "outputs" / "verification_report.csv",
        "manual_review": project_root / "outputs" / "manual_review.csv",
    }


def load_risk_report():
    """Load and validate Member 2's risk report without modifying it."""
    report_path = get_project_paths()["risk_report"]
    if not report_path.exists():
        raise FileNotFoundError(f"Risk report not found: {report_path}")

    report = pd.read_csv(report_path, dtype=str, skipinitialspace=True).fillna("")
    required_columns = [
        "finding_id",
        "access_id",
        "access_type",
        "resource",
        "access_status",
        "recommended_action",
        "review_required",
        "evidence_ref",
        "snapshot_id",
    ]
    missing = [c for c in required_columns if c not in report.columns]
    if missing:
        raise ValueError(f"Missing required columns: {missing}")
    if report["finding_id"].str.strip().eq("").any():
        raise ValueError("Risk report contains missing finding IDs.")
    if report["access_id"].str.strip().eq("").any():
        raise ValueError("Risk report contains missing access IDs.")
    if report["finding_id"].duplicated().any():
        raise ValueError("Risk report contains duplicate finding IDs.")

    review_values = {v.strip().lower() for v in report["review_required"]}
    if not review_values.issubset({"true", "false"}):
        raise ValueError("Unexpected review_required values. Expected True or False.")
    return report


def load_updated_access():
    """Load the post-remediation snapshot without modifying it."""
    snap_path = get_project_paths()["updated_access"]
    if not snap_path.exists():
        raise FileNotFoundError(f"Updated access snapshot not found: {snap_path}")
    return pd.read_csv(snap_path, dtype=str, skipinitialspace=True).fillna("")


def separate_findings(report):
    """Separate confirmed findings from records requiring manual review."""
    flags = report["review_required"].str.strip().str.lower()
    confirmed = report.loc[flags == "false"].copy()
    manual_review = report.loc[flags == "true"].copy()
    if len(confirmed) + len(manual_review) != len(report):
        raise ValueError("Some findings were not classified.")
    return confirmed, manual_review


def generate_remediation_requests(confirmed):
    requests = []
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for _, finding in confirmed.iterrows():
        requested_action = finding["recommended_action"].strip()
        if not requested_action:
            raise ValueError(f"Missing action for {finding['finding_id']}")
        requests.append({
            "action_id": f"ACT-{uuid4().hex[:10].upper()}",
            "finding_id": finding["finding_id"].strip(),
            "access_id": finding["access_id"].strip(),
            "requested_action": requested_action,
            "timestamp": now,
            "action_status": "Requested",
            "approval_ref": "",
            "completion_time": "",
            "simulation_only": True,
        })
    return requests


def simulate_approval_decisions(requests):
    """Record simulated approvals and completion metadata without touching real systems."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for req in requests:
        req["approval_status"] = "SIMULATED_APPROVED"
        req["approval_ref"] = req.get("approval_ref") or f"APR-{uuid4().hex[:8].upper()}"
        req["approval_timestamp"] = now
        req["action_status"] = "Completed"
        req["completion_time"] = now
        req["simulation_only"] = True
    return requests


def save_remediation_requests(requests):
    paths = get_project_paths()
    paths["outputs"].mkdir(parents=True, exist_ok=True)
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "total_requests": len(requests),
        "simulation_only": True,
        "actions": requests,
    }
    with open(paths["actions"], "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=4)


def save_manual_review(manual_review):
    paths = get_project_paths()
    paths["outputs"].mkdir(parents=True, exist_ok=True)
    manual_review.to_csv(paths["manual_review"], index=False, encoding="utf-8")


def classify_verification_state(action_status, after_status, evidence_ref, snapshot_matched, duplicate_match=False):
    action = (action_status or "").strip().lower()
    after = (after_status or "").strip().lower()
    evidence = (evidence_ref or "").strip()

    if duplicate_match:
        return "Unknown", "Ambiguous duplicate rows found in updated_access.csv for access_id."
    if not snapshot_matched or not evidence or after in {"", "unknown", "ambiguous"}:
        return "Unknown", "Missing, unmatched, or ambiguous post-remediation evidence."
    if after in DISABLED_STATES:
        return "Verified", "Updated snapshot confirms access is disabled or revoked."
    if after in ACTIVE_STATES and action in CLAIMED_DONE_STATES:
        return "Failed", "Remediation was claimed complete, but updated access remains active."
    if after in ACTIVE_STATES:
        return "Pending", "Remediation not yet completed; access remains active."
    return "Unknown", f"Unrecognized post-remediation access_status '{after_status}'."


def build_verification_report(risk_report, updated_access, remediation_actions):
    actions_by_finding = {
        str(item.get("finding_id", "")).strip(): item
        for item in remediation_actions
    }

    snap = updated_access.copy()
    snap["_key"] = snap["access_id"].astype(str).str.strip()
    counts = snap["_key"].value_counts().to_dict()
    unique_snap = snap.drop_duplicates(subset=["_key"], keep=False).set_index("_key")

    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    rows = []

    for _, finding in risk_report.iterrows():
        finding_id = finding["finding_id"].strip()
        access_id = finding["access_id"].strip()
        before_status = finding.get("access_status", "").strip()
        is_manual = finding.get("review_required", "").strip().lower() == "true"

        action = actions_by_finding.get(finding_id, {})
        action_status = str(action.get("action_status", "")).strip()
        approval_ref = str(action.get("approval_ref", "")).strip()

        match_count = counts.get(access_id, 0)
        matched = match_count == 1
        duplicate = match_count > 1

        if matched:
            snap_row = unique_snap.loc[access_id]
            after_status = str(snap_row.get("access_status", "")).strip()
            revocation_ts = str(snap_row.get("revocation_timestamp", "")).strip()
            evidence_ref = str(snap_row.get("evidence_ref", "")).strip()
        else:
            after_status = ""
            revocation_ts = ""
            evidence_ref = ""

        status, reason = classify_verification_state(
            action_status=action_status,
            after_status=after_status,
            evidence_ref=evidence_ref,
            snapshot_matched=matched,
            duplicate_match=duplicate,
        )
        if is_manual and status != "Verified":
            reason = f"Manual review required; {reason}"
        rows.append({
            "finding_id": finding_id,
            "access_id": access_id,
            "before_status": before_status,
            "after_status": after_status,
            "verification_status": status,
            "verification_timestamp": now_iso,
            "revocation_timestamp": revocation_ts,
            "approval_ref": approval_ref,
            "evidence_ref": evidence_ref,
            "reason": reason,
        })

    return pd.DataFrame(rows)


def save_verification_report(verification_df):
    paths = get_project_paths()
    paths["outputs"].mkdir(parents=True, exist_ok=True)
    verification_df.to_csv(paths["verification"], index=False, encoding="utf-8")


if __name__ == "__main__":
    risk_report = load_risk_report()
    updated_access = load_updated_access()
    confirmed, manual_review = separate_findings(risk_report)

    requests = generate_remediation_requests(confirmed)
    requests = simulate_approval_decisions(requests)
    save_remediation_requests(requests)
    save_manual_review(manual_review)

    verification_df = build_verification_report(risk_report, updated_access, requests)
    save_verification_report(verification_df)

    expected_ids = {
        r["finding_id"].strip(): r["access_id"].strip()
        for _, r in risk_report.iterrows()
    }
    actual_ids = {
        r["finding_id"].strip(): r["access_id"].strip()
        for _, r in verification_df.iterrows()
    }
    print("Verification IDs preserved:", expected_ids == actual_ids)