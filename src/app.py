
"""
The Silent Exit
Central application entry point.

Runs all four project modules in the correct sequence.
All remediation actions are simulated; no real access is revoked.
"""

import subprocess
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"

PIPELINE = [
    ("1. Identity reconciliation", SRC_DIR / "reconciliation" / "engine.py"),
    ("2. Risk analysis", SRC_DIR / "risk_analysis" / "risk_engine.py"),
    ("3. Offboarding simulation and verification", SRC_DIR / "offboarding" / "validator.py"),
    ("4. Compliance assessment and audit trail", SRC_DIR / "assurance" / "compliance_engine.py"),
]


def main():
    print("=" * 65)
    print("THE SILENT EXIT - EMPLOYEE OFFBOARDING PLATFORM")
    print("=" * 65)
    print("\nStarting integrated execution pipeline...\n")

    for stage_name, script_path in PIPELINE:
        print("\n" + "=" * 65)
        print(stage_name)
        print("=" * 65)

        if not script_path.exists():
            print(f"\nERROR: Required module not found: {script_path}")
            return 1

        try:
            subprocess.run(
                [sys.executable, str(script_path)],
                cwd=PROJECT_ROOT,
                check=True
            )
        except subprocess.CalledProcessError as error:
            print(f"\nERROR: Pipeline stopped during: {stage_name}")
            print(f"Module exited with code: {error.returncode}")
            return error.returncode

    print("\n" + "=" * 65)
    print("INTEGRATED EXECUTION COMPLETED SUCCESSFULLY")
    print("=" * 65)
    print("\nGenerated project outputs:")
    print("- outputs/findings.csv")
    print("- outputs/risk_report.csv")
    print("- outputs/remediation_actions.json")
    print("- outputs/verification_report.csv")
    print("- outputs/compliance_report.csv")
    print("- outputs/audit_trail.json")
    print("\nSimulation only. No real access was revoked.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
