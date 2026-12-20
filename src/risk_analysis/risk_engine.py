import json
from pathlib import Path
from datetime import datetime, timezone

import pandas as pd


# =====================================================
# 1. PROJECT PATHS
# =====================================================

ROOT_DIR = Path(__file__).resolve().parents[2]

CONFIG_FILE = ROOT_DIR / "config" / "risk_config.json"
INPUT_FILE = ROOT_DIR / "outputs" / "findings.csv"
OUTPUT_FILE = ROOT_DIR / "outputs" / "risk_report.csv"


# =====================================================
# 2. REQUIRED INPUT COLUMNS
# =====================================================

REQUIRED_COLUMNS = [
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


# Access types found in the synthetic dataset.
# These are recognized types, not additional risk bonuses.
KNOWN_ACCESS_TYPES = {
    "application",
    "application_account",
    "cloud",
    "cloud_permission",
    "token",
    "vpn"
}


# =====================================================
# 3. LOAD CONFIGURATION
# =====================================================

def load_config():

    if not CONFIG_FILE.exists():
        raise FileNotFoundError(
            f"Configuration file not found: {CONFIG_FILE}"
        )

    with open(CONFIG_FILE, "r", encoding="utf-8") as file:
        config = json.load(file)

    required_keys = [
        "risk_weights",
        "risk_thresholds",
        "maximum_score"
    ]

    for key in required_keys:
        if key not in config:
            raise ValueError(
                f"Missing configuration key: {key}"
            )

    return config


# =====================================================
# 4. NORMALIZE INPUT VALUES
# =====================================================

def normalize(value):

    if pd.isna(value):
        return ""

    return str(value).strip().lower()


# =====================================================
# 5. CLASSIFY RISK
# =====================================================

def classify_risk(score, thresholds):

    if score >= thresholds["critical"]:
        return "Critical"

    elif score >= thresholds["high"]:
        return "High"

    elif score >= thresholds["medium"]:
        return "Medium"

    return "Low"


# =====================================================
# 6. CALCULATE RISK
# =====================================================

def calculate_risk(row, config):

    weights = config["risk_weights"]

    score = 0
    factors = []
    unknown_values = []

    # ---------------------------------------------
    # Employment / Identity Status
    # ---------------------------------------------

    identity_status = normalize(row["identity_status"])

    employment_weights = weights["employment_status"]

    if identity_status in employment_weights:

        points = employment_weights[identity_status]
        score += points

        if points > 0:
            factors.append(
                f"Identity: {identity_status} (+{points})"
            )

    else:
        unknown_values.append("identity_status")

    # ---------------------------------------------
    # Privilege
    # ---------------------------------------------

    privilege = normalize(row["privilege"])

    privilege_weights = weights["privilege"]

    if privilege in privilege_weights:

        points = privilege_weights[privilege]
        score += points

        if points > 0:
            factors.append(
                f"Privilege: {privilege} (+{points})"
            )

    else:
        unknown_values.append("privilege")

    # ---------------------------------------------
    # Resource Sensitivity
    # ---------------------------------------------

    sensitivity = normalize(row["sensitivity"])

    sensitivity_weights = weights["sensitivity"]

    if sensitivity in sensitivity_weights:

        points = sensitivity_weights[sensitivity]
        score += points

        if points > 0:
            factors.append(
                f"Sensitivity: {sensitivity} (+{points})"
            )

    else:
        unknown_values.append("sensitivity")

    # ---------------------------------------------
    # Access Status
    # ---------------------------------------------

    access_status = normalize(row["access_status"])

    status_weights = weights["access_status"]

    if access_status in status_weights:

        points = status_weights[access_status]
        score += points

        if points > 0:
            factors.append(
                f"Access status: {access_status} (+{points})"
            )

    else:
        unknown_values.append("access_status")

    # ---------------------------------------------
    # Access Type
    # ---------------------------------------------

    access_type = normalize(row["access_type"])

    access_type_weights = weights["access_type"]

    if access_type == "vpn":

        points = access_type_weights.get("vpn", 0)
        score += points

        if points > 0:
            factors.append(
                f"Access type: VPN (+{points})"
            )

    elif access_type not in KNOWN_ACCESS_TYPES:

        unknown_values.append("access_type")

    # ---------------------------------------------
    # Maximum Score
    # ---------------------------------------------

    score = min(score, config["maximum_score"])

    # ---------------------------------------------
    # Risk Classification
    # ---------------------------------------------

    risk_level = classify_risk(
        score,
        config["risk_thresholds"]
    )

    # ---------------------------------------------
    # Manual Review
    # ---------------------------------------------

    review_required = (
        config.get("unknown_values_require_review", True)
        and len(unknown_values) > 0
    )

    # ---------------------------------------------
    # Generate Explanation
    # ---------------------------------------------

    if factors:
        factor_text = "; ".join(factors)
    else:
        factor_text = "No positive risk factors identified"

    if review_required:

        rationale = (
            f"Partial assessment: score {score}. "
            f"Manual review required for: "
            f"{', '.join(unknown_values)}."
        )

        recommended_action = (
            "Investigate missing or ambiguous information "
            "and confirm access ownership before deciding remediation."
        )

    elif risk_level == "Critical":

        rationale = (
            f"High-risk residual access detected. "
            f"Contributing factors: {factor_text}."
        )

        recommended_action = (
            "Prioritize immediate access revocation "
            "and independently verify removal."
        )

    elif risk_level == "High":

        rationale = (
            f"Elevated residual access risk. "
            f"Contributing factors: {factor_text}."
        )

        recommended_action = (
            "Review promptly and revoke unnecessary access."
        )

    elif risk_level == "Medium":

        rationale = (
            f"Moderate residual access risk. "
            f"Contributing factors: {factor_text}."
        )

        recommended_action = (
            "Review access permissions and remove unnecessary access."
        )

    else:

        rationale = (
            f"Lower assessed risk. "
            f"Contributing factors: {factor_text}."
        )

        recommended_action = (
            "Confirm access ownership and monitor until closure."
        )

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "risk_factors": factor_text,
        "risk_rationale": rationale,
        "recommended_action": recommended_action,
        "review_required": review_required
    }


# =====================================================
# 7. GENERATE RISK REPORT
# =====================================================

def generate_report(input_file=None, output_file=None):

    input_file = Path(input_file) if input_file else INPUT_FILE
    output_file = Path(output_file) if output_file else OUTPUT_FILE

    config = load_config()

    if not input_file.exists():
        raise FileNotFoundError(
            f"Input findings file not found: {input_file}"
        )

    print("Loading findings.csv...")

    df = pd.read_csv(input_file)

    # Check required columns
    missing_columns = [
        column for column in REQUIRED_COLUMNS
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}"
        )

    if df["finding_id"].isna().any():
        raise ValueError(
            "Input contains missing finding_id values."
        )

    if df["finding_id"].duplicated().any():
        raise ValueError(
            "Duplicate finding_id values found in input."
        )

    print("Calculating risk scores...")

    # Assess each finding
    assessments = df.apply(
        lambda row: calculate_risk(row, config),
        axis=1
    )

    assessment_df = pd.DataFrame(
        assessments.tolist(),
        index=df.index
    )

    # Preserve original input columns and finding IDs
    report = pd.concat(
        [df.copy(), assessment_df],
        axis=1
    )

    report["assessment_timestamp"] = (
        datetime.now(timezone.utc).isoformat(timespec="seconds")
    )

    # Create output directory if it doesn't exist
    output_file.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    report.to_csv(output_file, index=False)

    # Verify IDs have not changed
    if report["finding_id"].tolist() != df["finding_id"].tolist():
        raise RuntimeError(
            "Finding ID verification failed."
        )

    print("\nRisk analysis completed!")
    print(f"Total findings: {len(report)}")

    print("\nRisk distribution:")
    print(report["risk_level"].value_counts())

    print(
        "\nManual reviews required:",
        int(report["review_required"].sum())
    )

    print(f"\nReport saved: {output_file}")

    return report


# =====================================================
# 8. MAIN EXECUTION
# =====================================================

if __name__ == "__main__":

    try:
        generate_report()

    except Exception as error:
        print(f"\nERROR: {error}")
