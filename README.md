# Cloud Guardian Lite

A small, beginner-friendly, **100% offline** AWS cloud security portfolio project. It simulates how event-driven security automations respond to CloudTrail events using `moto` (`mock_aws`) and local sample JSON files—without connecting to any real AWS account or needing cloud credentials.

---

## What Problem This Solves

Misconfigurations and risky logins are two of the most common cloud security incidents:

1. **Accidental Public S3 Buckets**: An engineer attaches a public bucket policy (`Principal: "*"`) or a `public-read` ACL, exposing sensitive data to the internet. Cloud Guardian Lite detects the change and automatically locks the bucket down.
2. **Suspicious Console Logins**: Someone signs in to the AWS Console as the Root user, logs in without MFA, or signs in from an unexpected country. Cloud Guardian Lite flags the login with a clear severity level (`CRITICAL`, `HIGH`, or `MEDIUM`) so responders can investigate immediately.

---

## Architecture

In a real AWS environment, CloudTrail records API calls and sign-ins, EventBridge routes matching events to a Lambda function, and the function remediates or sends an alert:

```mermaid
flowchart LR
    CT[CloudTrail] --> EB[EventBridge]
    EB --> L1[Lambda: s3_public_bucket.py]
    EB --> L2[Lambda: risky_login.py]
    L1 -->|Auto-fix + Alert| AL[Structured Alert]
    L2 -->|Alert Only| AL
```

In this local project, `events/*.json` stand in for CloudTrail/EventBridge payloads, and `moto` (`mock_aws`) simulates S3 in memory.

---

## Project Structure

```text
cloud-guardian-lite/
  README.md
  requirements.txt            # boto3, moto[s3], pytest
  pytest.ini                  # pytest configuration
  src/
    __init__.py
    config.py                 # allowed countries, allow-listed buckets, IP->country map
    s3_public_bucket.py       # handler: detect + auto-fix public S3 bucket
    risky_login.py            # handler: detect risky console logins (alert only)
    alerts.py                 # single function to print structured alerts
  events/
    s3_public_policy.json
    s3_public_acl.json
    login_root.json
    login_no_mfa.json
    login_unusual_country.json
    login_normal.json
  tests/
    conftest.py               # dummy AWS env vars inside test fixtures only
    test_s3_public_bucket.py
    test_risky_login.py
  demo.py                     # replays S3 & login events with before/after output
```

---

## Auto-Fix vs. Alert-Only (and Why)

| Automation | Behavior | Why |
| :--- | :--- | :--- |
| **Public S3 Bucket** (`s3_public_bucket.py`) | **Auto-fix + Alert** | A publicly exposed bucket (not on `ALLOWLISTED_BUCKETS`) is almost always an urgent misconfiguration. Applying Block Public Access first and removing only the public policy statement or `AllUsers` ACL grant stops data exposure immediately while preserving private access. |
| **Risky Console Login** (`risky_login.py`) | **Alert only (never block)** | Blocking logins or locking users automatically can lock out legitimate administrators during an emergency or break-glass event. Alerting with `CRITICAL` (Root), `HIGH` (no MFA), or `MEDIUM` (unusual/unknown country) lets a human verify and respond safely. |

---

## How to Run the Tests and Demo (Windows PowerShell)

1. Open PowerShell in the cloned project folder:
   ```powershell
   cd cloud-guardian-lite
   ```
2. Create and activate the virtual environment (if not already set up):
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
3. Run the unit test suite and demo:
   ```powershell
   pytest -v
   python demo.py
   ```

> **Note (PowerShell Execution Policy):** If Windows blocks `Activate.ps1` with a `running scripts is disabled` error, you do not need to change your system policy—just call the `.venv` executables directly:
> ```powershell
> .\.venv\Scripts\pytest.exe -v
> .\.venv\Scripts\python.exe demo.py
> ```

---

## Limitations

- **Brief exposure window**: Because remediation reacts to CloudTrail/EventBridge events *after* the API call succeeds, a bucket can be briefly public for a few seconds before the fix runs (preventative SCPs or account-level Block Public Access are still recommended in production).
- **`moto` simulates configuration, not real S3 enforcement**: `moto` checks and stores Block Public Access settings, policies, and ACLs accurately for testing, but it does not enforce real-world S3 internet routing or IAM evaluation.
- **Static IP lookup table**: `src/config.py` uses a small offline dictionary of RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) rather than a live GeoIP database.

---

## Future Improvements

Future improvements: Terraform deployment, SNS alerts, dashboard, honeytoken keys.
