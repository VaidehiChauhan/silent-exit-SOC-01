
import pandas as pd
import pytest

from pathlib import Path
import sys

# Allow Python to locate the reconciliation module
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from reconciliation.engine import load_datasets, DATA_DIR


def test_missing_input_file(monkeypatch, tmp_path):

    # Create an empty temporary data folder
    monkeypatch.setattr(
        "reconciliation.engine.DATA_DIR",
        tmp_path
    )

    with pytest.raises(FileNotFoundError):
        load_datasets()


def test_missing_required_column(monkeypatch, tmp_path):

    # Create a temporary HR file with a missing column
    hr_data = pd.DataFrame({
        "employee_id": ["EMP001"],
        "employment_status": ["terminated"],
        "department": ["Finance"]
    })

    hr_data.to_csv(
        tmp_path / "hr_records.csv",
        index=False
    )

    monkeypatch.setattr(
        "reconciliation.engine.DATA_DIR",
        tmp_path
    )

    with pytest.raises(ValueError, match="end_timestamp"):
        load_datasets()
