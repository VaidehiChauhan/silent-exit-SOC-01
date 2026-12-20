
import pandas as pd
from pathlib import Path
from datetime import datetime, timezone


# ============================================================
# 1. PROJECT PATHS AND OUTPUT SETTINGS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"
OUTPUT_DIR = PROJECT_ROOT / "outputs"

OUTPUT_COLUMNS = [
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


# ============================================================
# 2. REQUIRED INPUT COLUMNS
# ============================================================

REQUIRED_COLUMNS = {
    "hr_records.csv": [
        "employee_id",
        "employment_status",
        "end_timestamp",
        "department"
    ],

    "application_access.csv": [
        "access_id",
        "employee_id",
        "account_id",
        "application",
        "access_status",
        "privilege",
        "sensitivity",
        "last_login_timestamp"
    ],

    "cloud_permissions.csv": [
        "access_id",
        "employee_id",
        "account_id",
        "resource",
        "role",
        "access_status",
        "privilege",
        "sensitivity"
    ],

    "token_inventory.csv": [
        "access_id",
        "token_ref",
        "owner_id",
        "application",
        "expiry_timestamp",
        "revocation_status"
    ]
}


# ============================================================
# 3. LOAD AND VALIDATE DATASETS
# ============================================================

def load_datasets():
    """Load all four CSV files and validate required columns."""

    datasets = {}

    for filename, required_columns in REQUIRED_COLUMNS.items():

        file_path = DATA_DIR / filename

        if not file_path.exists():
            raise FileNotFoundError(
                f"Required input file not found: {file_path}"
            )

        df = pd.read_csv(file_path)

        missing_columns = [
            column for column in required_columns
            if column not in df.columns
        ]

        if missing_columns:
            raise ValueError(
                f"{filename} is missing columns: {missing_columns}"
            )

        datasets[filename] = df

        print(f"[OK] {filename}: {len(df)} records loaded")

    return datasets


# ============================================================
# 4. NORMALIZE DATASETS
# ============================================================

def normalize_datasets(datasets):
    """Standardize identifiers, statuses and timestamps."""

    identifier_columns = {
        "hr_records.csv": ["employee_id"],

        "application_access.csv": [
            "access_id", "employee_id", "account_id"
        ],

        "cloud_permissions.csv": [
            "access_id", "employee_id", "account_id"
        ],

        "token_inventory.csv": [
            "access_id", "token_ref", "owner_id"
        ]
    }

    text_columns = {
        "hr_records.csv": ["employment_status"],

        "application_access.csv": [
            "access_status", "privilege", "sensitivity"
        ],

        "cloud_permissions.csv": [
            "access_status", "privilege", "sensitivity"
        ],

        "token_inventory.csv": ["revocation_status"]
    }

    timestamp_columns = {
        "hr_records.csv": [
            "joining_timestamp", "end_timestamp"
        ],

        "application_access.csv": [
            "last_login_timestamp"
        ],

        "token_inventory.csv": [
            "expiry_timestamp"
        ]
    }

    for filename, df in datasets.items():

        for column in identifier_columns.get(filename, []):
            df[column] = df[column].astype("string").str.strip()

        for column in text_columns.get(filename, []):
            df[column] = (
                df[column]
                .astype("string")
                .str.strip()
                .str.lower()
            )

        for column in timestamp_columns.get(filename, []):
            df[column] = pd.to_datetime(
                df[column],
                errors="coerce",
                utc=True
            )

        print(f"[OK] {filename}: data normalized")

    return datasets


# ============================================================
# 5. CREATE A COMMON FINDING RECORD
# ============================================================

def create_finding(
    access_id,
    employee_id,
    account_id,
    access_type,
    resource,
    privilege,
    sensitivity,
    identity_status,
    access_status,
    finding_type,
    evidence_ref,
    snapshot_id
):
    """Create one finding using the agreed 13-column structure."""

    prefix = {
        "application_account": "APP",
        "cloud_permission": "CLOUD",
        "application_token": "TOKEN"
    }.get(access_type, "UNKNOWN")

    return {
        "finding_id": f"F-{prefix}-{access_id}",
        "employee_id": employee_id,
        "account_id": account_id,
        "access_id": access_id,
        "access_type": access_type,
        "resource": resource,
        "privilege": privilege,
        "sensitivity": sensitivity,
        "identity_status": identity_status,
        "access_status": access_status,
        "finding_type": finding_type,
        "evidence_ref": evidence_ref,
        "snapshot_id": snapshot_id
    }


# ============================================================
# 6. RECONCILE APPLICATION ACCESS
# ============================================================

def reconcile_application_access(datasets, snapshot_id):

    hr = datasets["hr_records.csv"]
    app = datasets["application_access.csv"]

    merged = app.merge(
        hr[["employee_id", "employment_status"]],
        on="employee_id",
        how="left"
    )

    findings = []

    for _, row in merged.iterrows():

        if row["access_status"] != "active":
            continue

        identity_status = row["employment_status"]

        if pd.isna(identity_status):
            finding_type = "orphan_account"
            identity_status = "unknown"

        elif identity_status in ["terminated", "expired"]:
            finding_type = "residual_access"

        else:
            continue

        finding = create_finding(
            access_id=row["access_id"],
            employee_id=row["employee_id"],
            account_id=row["account_id"],
            access_type="application_account",
            resource=row["application"],
            privilege=row["privilege"],
            sensitivity=row["sensitivity"],
            identity_status=identity_status,
            access_status=row["access_status"],
            finding_type=finding_type,
            evidence_ref=f"application_access.csv:{row['access_id']}",
            snapshot_id=snapshot_id
        )

        findings.append(finding)

    return findings


# ============================================================
# 7. RECONCILE CLOUD PERMISSIONS
# ============================================================

def reconcile_cloud_permissions(datasets, snapshot_id):

    hr = datasets["hr_records.csv"]
    cloud = datasets["cloud_permissions.csv"]

    merged = cloud.merge(
        hr[["employee_id", "employment_status"]],
        on="employee_id",
        how="left"
    )

    findings = []

    for _, row in merged.iterrows():

        if row["access_status"] != "active":
            continue

        identity_status = row["employment_status"]

        if pd.isna(identity_status):
            finding_type = "orphan_account"
            identity_status = "unknown"

        elif identity_status in ["terminated", "expired"]:
            finding_type = "residual_access"

        else:
            continue

        finding = create_finding(
            access_id=row["access_id"],
            employee_id=row["employee_id"],
            account_id=row["account_id"],
            access_type="cloud_permission",
            resource=row["resource"],
            privilege=row["privilege"],
            sensitivity=row["sensitivity"],
            identity_status=identity_status,
            access_status=row["access_status"],
            finding_type=finding_type,
            evidence_ref=f"cloud_permissions.csv:{row['access_id']}",
            snapshot_id=snapshot_id
        )

        findings.append(finding)

    return findings


# ============================================================
# 8. RECONCILE TOKEN INVENTORY
# ============================================================

def reconcile_tokens(datasets, snapshot_id):

    hr = datasets["hr_records.csv"]
    tokens = datasets["token_inventory.csv"]

    # Token owner_id maps to HR employee_id.
    merged = tokens.merge(
        hr[["employee_id", "employment_status"]],
        left_on="owner_id",
        right_on="employee_id",
        how="left"
    )

    findings = []

    for _, row in merged.iterrows():

        if row["revocation_status"] != "not revoked":
            continue

        identity_status = row["employment_status"]

        if pd.isna(identity_status):
            finding_type = "orphan_account"
            identity_status = "unknown"

        elif identity_status in ["terminated", "expired"]:
            finding_type = "residual_access"

        else:
            continue

        finding = create_finding(
            access_id=row["access_id"],
            employee_id=row["owner_id"],
            account_id="",
            access_type="application_token",
            resource=row["application"],
            privilege="unknown",
            sensitivity="unknown",
            identity_status=identity_status,
            access_status=row["revocation_status"],
            finding_type=finding_type,
            evidence_ref=(
                f"token_inventory.csv:{row['access_id']}"
                f":{row['token_ref']}"
            ),
            snapshot_id=snapshot_id
        )

        findings.append(finding)

    return findings


# ============================================================
# 9. GENERATE FINAL FINDINGS REPORT
# ============================================================

def generate_findings(datasets):

    # One snapshot identifier for this execution.
    snapshot_id = (
        "SNAP-"
        + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    )

    application_findings = reconcile_application_access(
        datasets, snapshot_id
    )

    cloud_findings = reconcile_cloud_permissions(
        datasets, snapshot_id
    )

    token_findings = reconcile_tokens(
        datasets, snapshot_id
    )

    all_findings = (
        application_findings
        + cloud_findings
        + token_findings
    )

    findings_df = pd.DataFrame(
        all_findings,
        columns=OUTPUT_COLUMNS
    )

    # Check that finding IDs are unique.
    if findings_df["finding_id"].duplicated().any():
        raise ValueError("Duplicate finding IDs detected.")

    # Create output directory if it does not exist.
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    output_file = OUTPUT_DIR / "findings.csv"

    findings_df.to_csv(output_file, index=False)

    print("\n--- FINAL FINDINGS SUMMARY ---")
    print(f"Application findings: {len(application_findings)}")
    print(f"Cloud findings: {len(cloud_findings)}")
    print(f"Token findings: {len(token_findings)}")
    print(f"Total findings: {len(findings_df)}")

    print("\nFinding types:")
    if not findings_df.empty:
        print(findings_df["finding_type"].value_counts().to_string())

    print("\nOutput columns:")
    print(findings_df.columns.tolist())

    print(f"\n[OK] Findings exported to: {output_file}")

    return findings_df


# ============================================================
# 10. MAIN PROGRAM
# ============================================================

if __name__ == "__main__":

    print("\nStarting Identity Access Reconciliation Engine\n")

    datasets = load_datasets()

    print("\n--- NORMALIZATION ---")
    datasets = normalize_datasets(datasets)

    print("\n--- FINDINGS GENERATION ---")
    findings = generate_findings(datasets)

    print("\nReconciliation engine completed successfully.")
