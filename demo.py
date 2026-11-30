"""Offline interactive demo for Cloud Guardian Lite.

Simulates AWS S3 inside moto's mock_aws (zero real AWS calls or credentials),
demonstrates before/after remediation of public S3 buckets, and replays
sample CloudTrail-style login events to show alert-only detections.
"""

import json
from pathlib import Path

import boto3
from botocore.exceptions import ClientError
from moto import mock_aws

from src.risky_login import handle_login_event
from src.s3_public_bucket import ALL_USERS_GROUP_URI, handle_s3_event

EVENTS_DIR = Path(__file__).resolve().parent / "events"


def load_event(filename: str) -> dict:
    """Load a sample CloudTrail-style JSON event from the events/ folder."""
    with (EVENTS_DIR / filename).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def is_bucket_public(s3_client, bucket_name: str) -> bool:
    """Check whether a bucket currently has a public policy or AllUsers ACL."""
    try:
        policy_json = s3_client.get_bucket_policy(Bucket=bucket_name)["Policy"]
        policy = json.loads(policy_json)
        for stmt in policy.get("Statement", []):
            if stmt.get("Effect") == "Allow" and stmt.get("Principal") == "*":
                return True
    except ClientError:
        pass

    acl = s3_client.get_bucket_acl(Bucket=bucket_name)
    for grant in acl.get("Grants", []):
        if grant.get("Grantee", {}).get("URI") == ALL_USERS_GROUP_URI:
            return True

    return False


def run_s3_demo() -> None:
    """Demonstrate S3 public bucket auto-remediation using mock_aws."""
    print("\n=== DEMO 1: PUBLIC S3 BUCKET AUTO-REMEDIATION ===\n")

    with mock_aws():
        s3 = boto3.client(
            "s3",
            region_name="us-east-1",
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
        )

        # 1A. Public Bucket Policy demo
        policy_event = load_event("s3_public_policy.json")
        policy_bucket = policy_event["requestParameters"]["bucketName"]
        bucket_policy = policy_event["requestParameters"]["bucketPolicy"]

        s3.create_bucket(Bucket=policy_bucket)
        s3.put_bucket_policy(Bucket=policy_bucket, Policy=json.dumps(bucket_policy))

        print(f"Bucket '{policy_bucket}' (PutBucketPolicy):")
        print("BEFORE: public" if is_bucket_public(s3, policy_bucket) else "BEFORE: private")

        handle_s3_event(policy_event, s3_client=s3)

        pab = s3.get_public_access_block(Bucket=policy_bucket)[
            "PublicAccessBlockConfiguration"
        ]
        print("AFTER: private" if not is_bucket_public(s3, policy_bucket) else "AFTER: public")
        print(f"Block Public Access settings: {pab}\n")

        # 1B. Public Bucket ACL demo
        acl_event = load_event("s3_public_acl.json")
        acl_bucket = acl_event["requestParameters"]["bucketName"]

        s3.create_bucket(Bucket=acl_bucket)
        s3.put_bucket_acl(Bucket=acl_bucket, ACL="public-read")

        print(f"Bucket '{acl_bucket}' (PutBucketAcl):")
        print("BEFORE: public" if is_bucket_public(s3, acl_bucket) else "BEFORE: private")

        handle_s3_event(acl_event, s3_client=s3)

        print("AFTER: private" if not is_bucket_public(s3, acl_bucket) else "AFTER: public")


def run_login_demo() -> None:
    """Replay sample ConsoleLogin events and print any security alerts."""
    print("\n=== DEMO 2: RISKY CONSOLE LOGIN DETECTION (ALERT ONLY) ===\n")

    login_files = [
        "login_root.json",
        "login_no_mfa.json",
        "login_unusual_country.json",
        "login_normal.json",
    ]

    for filename in login_files:
        print(f"Replaying {filename}...")
        event = load_event(filename)
        result = handle_login_event(event)
        if not result.get("alerted"):
            print(
                f"No alert: normal login for '{result.get('who')}' "
                f"from {result.get('ip')} ({result.get('country')})."
            )
        print()


if __name__ == "__main__":
    run_s3_demo()
    run_login_demo()
