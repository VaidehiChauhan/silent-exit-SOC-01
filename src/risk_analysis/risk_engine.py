
import pandas as pd
import json
from pathlib import Path
from datetime import datetime, timezone

# --------------------------------
# 1. FILE PATHS
# --------------------------------

BASE_DIR = Path(__file__).resolve().parent

INPUT_FILE = BASE_DIR / "findings.csv"
CONFIG_FILE = BASE_DIR / "risk_config.json"
OUTPUT_FILE = BASE_DIR / "risk_report.csv"


# --------------------------------
# 2. LOAD CONFIGURATION
# --------------------------------

def load_config():

    with open(CONFIG_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


# --------------------------------
# 3. NORMALIZE VALUES
# --------------------------------

def normalize(value):

    if pd.isna(value):
        return ""

    return str(value).strip().lower()


# --------------------------------
# 4. CLASSIFY RISK
# --------------------------------

def classify_risk(score, thresholds):

    if score >= thresholds["critical"]:
        return "Critical"

    elif score >= thresholds["high"]:
        return "High"

    elif score >= thresholds["medium"]:
        return "Medium"

    return "Low"


# --------------------------------
# 5. CALCULATE RISK
# --------------------------------

def calculate_risk(row, config):

    weights = config["risk_weights"]

    score = 0
    factors = []
    unknown_values = []

    # Identity status
    identity = normalize(row["identity_status"])

    if identity in weights["identity_status"]:

        points = weights["identity_status"][identity]
        score += points

        if points > 0:
            factors.append(f"Identity: {identity} (+{points})")

    else:
        unknown_values.append("identity_status")


    # Privilege
    privilege = normalize(row["privilege"])

    if privilege in weights["privilege"]:

        points = weights["privilege"][privilege]
        score += points

        if points > 0:
            factors.append(f"Privilege: {privilege} (+{points})")

    else:
        unknown_values.append("privilege")


    # Sensitivity
    sensitivity = normalize(row["sensitivity"])

    if sensitivity in weights["sensitivity"]:

        points = weights["sensitivity"][sensitivity]
        score += points

        if points > 0:
            factors.append(f"Sensitivity: {sensitivity} (+{points})")

    else:
        unknown_values.append("sensitivity")


    # Access status
    status = normalize(row["access_status"])

    if status in weights["access_status"]:

        points = weights["access_status"][status]
        score += points

        if points > 0:
            factors.append(f"Access status: {status} (+{points})")

    else:
        unknown_values.append("access_status")


    
    # Access type
    access_type = normalize(row["access_type"])

    if access_type in weights["access_type"]:

        points = weights["access_type"][access_type]
        score += points

        if points > 0:
            factors.append(
                f"Access type: {access_type} (+{points})"
            )

    elif access_type not in [
        "cloud",
        "application",
        "token",
        "application_on_account",
        "application_account",
        "cloud_permission"
    ]:
        unknown_values.append("access_type")



    # Maximum score
    score = min(score, config["maximum_score"])

    # Risk level
    risk_level = classify_risk(
        score,
        config["risk_thresholds"]
    )

    # Manual review
    review_required = (
        bool(unknown_values)
        and config["unknown_values_require_review"]
    )

    if normalize(row["finding_type"]) in [
        "unknown_owner",
        "ambiguous_match"
    ]:
        review_required = True

    # Explanation
    if review_required:

        rationale = (
            f"Partial assessment: score {score}. "
            f"Manual review required for: {', '.join(unknown_values)}."
        )

        action = (
            "Investigate missing or ambiguous information and "
            "confirm ownership before deciding remediation."
        )

    else:

        rationale = (
            f"{row['identity_status']} identity retains "
            f"{row['access_status']} {row['access_type']} access "
            f"to {row['resource']} with {row['privilege']} "
            f"privilege and {row['sensitivity']} sensitivity."
        )

        if risk_level == "Critical":
            action = (
                "Prioritize access revocation and independently verify."
            )

        elif risk_level == "High":
            action = (
                "Review promptly and revoke unnecessary access."
            )

        elif risk_level == "Medium":
            action = (
                "Investigate and confirm whether access is still required."
            )

        else:
            action = (
                "Document the finding and monitor access status."
            )

    return pd.Series({

        "risk_score": score,
        "risk_level": risk_level,
        "risk_factors": "; ".join(factors),
        "risk_rationale": rationale,
        "recommended_action": action,
        "review_required": review_required

    })


# --------------------------------
# 6. GENERATE RISK REPORT
# --------------------------------

def generate_report():

    print("Loading findings.csv...")

    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            "findings.csv not found. Place Member 1's file "
            "in the same folder as risk_engine.py."
        )

    findings = pd.read_csv(INPUT_FILE)

    config = load_config()

    required_columns = [
        "finding_id",
        "employee_id",
        "account_id",
        "access_id",
        "access_type",
        "resource",
        "privilege",
        "sensitivity",
        "identity_status",
        "access_status",
        "finding_type",
        "evidence_ref",
        "snapshot_id"
    ]

    missing = [
        column for column in required_columns
        if column not in findings.columns
    ]

    if missing:
        raise ValueError(f"Missing columns: {missing}")

    # Preserve original finding IDs
    if findings["finding_id"].isna().any():
        raise ValueError("Missing finding_id detected.")

    if findings["finding_id"].astype(str).duplicated().any():
        raise ValueError("Duplicate finding_id detected.")

    print("Calculating risk scores...")

    results = findings.apply(
        lambda row: calculate_risk(row, config),
        axis=1
    )

    # Keep original columns and IDs unchanged
    report = pd.concat(
        [findings.reset_index(drop=True),
         results.reset_index(drop=True)],
        axis=1
    )

    report["assessment_timestamp"] = (
        datetime.now(timezone.utc).astimezone().isoformat(
            timespec="seconds"
        )
    )

    report.to_csv(
        OUTPUT_FILE,
        index=False,
        encoding="utf-8-sig"
    )

    print("\nRisk analysis completed!")
    print("Total findings:", len(report))

    print("\nRisk distribution:")
    print(report["risk_level"].value_counts())

    print(
        "\nManual reviews required:",
        int(report["review_required"].sum())
    )

    print("\nReport saved:", OUTPUT_FILE)


# --------------------------------
# 7. RUN PROGRAM
# --------------------------------

if __name__ == "__main__":
    generate_report()
