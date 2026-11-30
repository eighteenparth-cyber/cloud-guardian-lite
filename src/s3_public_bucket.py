"""S3 Public Bucket auto-remediation handler (offline / moto compatible).

Listens for CloudTrail-style PutBucketPolicy or PutBucketAcl events.
If a bucket (not on the allow-list) is made public:
  1. Turns on all four S3 Block Public Access settings first.
  2. Removes only the public policy statement(s) or AllUsers ACL grant(s).
  3. Prints a structured security alert.
"""

import json
from typing import Any, Optional

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from src.alerts import emit_alert
from src.config import ALLOWLISTED_BUCKETS

ALL_USERS_GROUP_URI = "http://acs.amazonaws.com/groups/global/AllUsers"

BLOCK_PUBLIC_ACCESS_CONFIG = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def _is_public_principal(principal: Any) -> bool:
    """Return True if an IAM policy Principal grants access to everyone ('*')."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for value in principal.values():
            if value == "*":
                return True
            if isinstance(value, list) and "*" in value:
                return True
    return False


def _is_public_statement(statement: dict) -> bool:
    """Return True if a bucket policy statement allows public access."""
    return (
        statement.get("Effect") == "Allow"
        and _is_public_principal(statement.get("Principal"))
    )


def _is_all_users_grant(grant: dict) -> bool:
    """Return True if an S3 ACL grant targets the global AllUsers group."""
    grantee = grant.get("Grantee", {})
    return grantee.get("URI") == ALL_USERS_GROUP_URI


def _enable_block_public_access(s3_client: Any, bucket_name: str) -> None:
    """Apply all four S3 Block Public Access settings to the bucket."""
    s3_client.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration=BLOCK_PUBLIC_ACCESS_CONFIG,
    )


def _remediate_bucket_policy(s3_client: Any, bucket_name: str, who: str) -> dict:
    """Detect and remove public statements from a bucket policy."""
    try:
        response = s3_client.get_bucket_policy(Bucket=bucket_name)
    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code", "")
        if error_code == "NoSuchBucketPolicy":
            return {"status": "clean", "bucket": bucket_name, "action": "none"}
        raise

    policy = json.loads(response["Policy"])
    statements = policy.get("Statement", [])
    # Normalize single-dict Statement to a list so we can filter uniformly.
    if isinstance(statements, dict):
        statements = [statements]

    public_statements = [s for s in statements if _is_public_statement(s)]
    if not public_statements:
        return {"status": "clean", "bucket": bucket_name, "action": "none"}

    # Step 1: Turn on all four Block Public Access settings first.
    _enable_block_public_access(s3_client, bucket_name)

    # Step 2: Remove only the public statements, keeping any private ones.
    private_statements = [s for s in statements if not _is_public_statement(s)]
    if private_statements:
        policy["Statement"] = private_statements
        s3_client.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(policy))
    else:
        s3_client.delete_bucket_policy(Bucket=bucket_name)

    emit_alert(
        severity="HIGH",
        title="Public S3 Bucket Policy Auto-Fixed",
        who=who,
        reason=f"Bucket '{bucket_name}' had a public Allow policy (Principal '*').",
        action="Enabled Block Public Access and removed public policy statement(s).",
    )
    return {
        "status": "remediated",
        "bucket": bucket_name,
        "action": "policy_fixed",
    }


def _remediate_bucket_acl(s3_client: Any, bucket_name: str, who: str) -> dict:
    """Detect and remove AllUsers grants from a bucket ACL."""
    acl = s3_client.get_bucket_acl(Bucket=bucket_name)
    grants = acl.get("Grants", [])
    public_grants = [g for g in grants if _is_all_users_grant(g)]

    if not public_grants:
        return {"status": "clean", "bucket": bucket_name, "action": "none"}

    # Step 1: Turn on all four Block Public Access settings first.
    _enable_block_public_access(s3_client, bucket_name)

    # Step 2: Remove only the AllUsers grant(s), preserving owner/private grants.
    private_grants = [g for g in grants if not _is_all_users_grant(g)]
    s3_client.put_bucket_acl(
        Bucket=bucket_name,
        AccessControlPolicy={
            "Owner": acl["Owner"],
            "Grants": private_grants,
        },
    )

    emit_alert(
        severity="HIGH",
        title="Public S3 Bucket ACL Auto-Fixed",
        who=who,
        reason=f"Bucket '{bucket_name}' had a public AllUsers ACL grant.",
        action="Enabled Block Public Access and removed AllUsers ACL grant(s).",
    )
    return {
        "status": "remediated",
        "bucket": bucket_name,
        "action": "acl_fixed",
    }


def handle_s3_event(event: dict, s3_client: Optional[Any] = None) -> dict:
    """Handle a CloudTrail-style S3 PutBucketPolicy or PutBucketAcl event.

    Safe to run multiple times and catches errors without crashing.
    """
    event_name = event.get("eventName")
    request_params = event.get("requestParameters") or {}
    bucket_name = request_params.get("bucketName")
    who = (event.get("userIdentity") or {}).get("arn") or "unknown"

    if event_name not in {"PutBucketPolicy", "PutBucketAcl"} or not bucket_name:
        return {"status": "ignored", "reason": "Not a supported S3 bucket event."}

    if bucket_name in ALLOWLISTED_BUCKETS:
        return {
            "status": "skipped",
            "bucket": bucket_name,
            "reason": "Bucket is in ALLOWLISTED_BUCKETS.",
        }

    client = s3_client or boto3.client("s3")

    try:
        if event_name == "PutBucketPolicy":
            return _remediate_bucket_policy(client, bucket_name, who)
        return _remediate_bucket_acl(client, bucket_name, who)
    except (ClientError, BotoCoreError, json.JSONDecodeError, ValueError) as exc:
        print(f"[ERROR] Failed to process S3 event for bucket '{bucket_name}': {exc}")
        return {"status": "error", "bucket": bucket_name, "error": str(exc)}
