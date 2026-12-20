
# The Silent Exit

## Employee Offboarding Security and Access Assurance Platform

The Silent Exit is an offline employee offboarding security platform designed to identify residual access, assess security risks, simulate access remediation, independently verify access removal, and evaluate compliance with offboarding policies.

The project uses synthetic datasets and Python-based processing to demonstrate a structured and auditable employee offboarding workflow.

## Project Objectives

- Reconcile HR records with application, cloud and token access inventories.
- Identify residual access and orphan accounts.
- Assess the risk associated with outstanding access.
- Simulate access remediation.
- Independently verify access removal using updated access records.
- Evaluate compliance against defined offboarding policies.
- Generate compliance reports and an audit trail.

## Project Architecture

| Module | Responsibility |
|---|---|
| Reconciliation | Compare HR records against access inventories |
| Risk Analysis | Calculate risk scores and recommend actions |
| Offboarding | Simulate remediation and verify access removal |
| Assurance | Evaluate policy compliance and generate audit trails |

## Repository Structure

```text
silent-exit-SOC-01/
│
├── README.md
├── requirements.txt
├── .gitignore
│
├── src/
│   ├── reconciliation/
│   ├── risk_analysis/
│   ├── offboarding/
│   ├── assurance/
│   └── app.py
│
├── data/
├── config/
├── outputs/
├── tests/
├── docs/
└── evidence/
```

## Technology Stack

- Python
- Pandas
- Pytest
- CSV and JSON
- Git and GitHub

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/VaidehiChauhan/silent-exit-SOC-01.git
```

### 2. Navigate to the project directory

```bash
cd silent-exit-SOC-01
```

### 3. Create a virtual environment

```bash
python -m venv .venv
```

### 4. Activate the virtual environment

Windows:

```bash
.venv\Scripts\activate
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

## Testing

Run the automated test suite using:

```bash
python -m pytest tests -v
```

## Expected Outputs

The integrated platform is intended to generate:

- Findings report
- Risk assessment report
- Updated access inventory
- Verification report
- Compliance report
- Audit trail

The final output files will be maintained in the `outputs/` directory.

## Security and Scope

- The project uses synthetic data only.
- No production employee records or credentials are used.
- No real cloud or application access is revoked.
- Remediation is simulated for demonstration and testing.
- Unknown or incomplete information should be flagged for manual review.

## Team Contributions

The project is divided into four development modules:

- Member 1: Reconciliation
- Member 2: Risk Analysis
- Member 3: Offboarding and Verification
- Member 4: Compliance and Audit Assurance

## **Project Status: Completed — v1.0-submission**

The project has successfully completed core development, integration, testing, and functional validation. All four modules are connected through a unified Python CLI entry point.

**Execution:** Successful end-to-end CLI execution.

**Testing:** 32 automated tests passed.

**Assessment:** 20 findings assessed, 20 compliance violations identified, and 7 cases flagged for manual review.

**Outputs:** Findings, risk assessment, verification, compliance report, and audit trail.

**Safety:** Offline simulation using synthetic data only. No real accounts, credentials, or access permissions are modified.
