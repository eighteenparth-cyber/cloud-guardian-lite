"""Unit tests for the S3 public bucket auto-remediation handler."""

import json

import boto3
from botocore.exceptions import ClientError
from moto import mock_aws

from src.s3_public_bucket import ALL_USERS_GROUP_URI, handle_s3_event


def _make_put_policy_event(bucket_name: str) -> dict:
    """Build a minimal CloudTrail-style PutBucketPolicy event."""
    return {
        "eventSource": "s3.amazonaws.com",
        "eventName": "PutBucketPolicy",
        "userIdentity": {"arn": "arn:aws:iam::123456789012:user/dev"},
        "requestParameters": {"bucketName": bucket_name},
    }


def _make_put_acl_event(bucket_name: str) -> dict:
    """Build a minimal CloudTrail-style PutBucketAcl event."""
    return {
        "eventSource": "s3.amazonaws.com",
        "eventName": "PutBucketAcl",
        "userIdentity": {"arn": "arn:aws:iam::123456789012:user/dev"},
        "requestParameters": {"bucketName": bucket_name},
    }


def _assert_all_public_access_blocked(s3_client, bucket_name: str) -> None:
    """Assert that all four S3 Block Public Access flags are True."""
    pab = s3_client.get_public_access_block(Bucket=bucket_name)
    config = pab["PublicAccessBlockConfiguration"]
    assert config["BlockPublicAcls"] is True
    assert config["IgnorePublicAcls"] is True
    assert config["BlockPublicPolicy"] is True
    assert config["RestrictPublicBuckets"] is True


@mock_aws
def test_public_bucket_policy_is_fixed(capsys):
    s3 = boto3.client("s3", region_name="us-east-1")
    bucket = "demo-company-data"
    s3.create_bucket(Bucket=bucket)

    # Mix a public statement with a private statement so we verify only the public one is removed.
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "PublicRead",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
            {
                "Sid": "InternalRoleAccess",
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))

    result = handle_s3_event(_make_put_policy_event(bucket))

    assert result["status"] == "remediated"
    _assert_all_public_access_blocked(s3, bucket)

    updated = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert len(updated["Statement"]) == 1
    assert updated["Statement"][0]["Sid"] == "InternalRoleAccess"

    output = capsys.readouterr().out
    assert "[HIGH]" in output
    assert bucket in output


@mock_aws
def test_public_only_bucket_policy_is_deleted():
    s3 = boto3.client("s3", region_name="us-east-1")
    bucket = "public-only-bucket"
    s3.create_bucket(Bucket=bucket)

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "PublicRead",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket}/*",
            }
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))

    result = handle_s3_event(_make_put_policy_event(bucket))

    assert result["status"] == "remediated"
    _assert_all_public_access_blocked(s3, bucket)

    try:
        s3.get_bucket_policy(Bucket=bucket)
        assert False, "Expected NoSuchBucketPolicy after removing the only statement"
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == "NoSuchBucketPolicy"


@mock_aws
def test_public_bucket_acl_is_fixed(capsys):
    s3 = boto3.client("s3", region_name="us-east-1")
    bucket = "demo-logs-bucket"
    s3.create_bucket(Bucket=bucket)
    s3.put_bucket_acl(Bucket=bucket, ACL="public-read")

    result = handle_s3_event(_make_put_acl_event(bucket))

    assert result["status"] == "remediated"
    _assert_all_public_access_blocked(s3, bucket)

    acl = s3.get_bucket_acl(Bucket=bucket)
    uris = [g.get("Grantee", {}).get("URI") for g in acl.get("Grants", [])]
    assert ALL_USERS_GROUP_URI not in uris

    output = capsys.readouterr().out
    assert "[HIGH]" in output
    assert bucket in output


@mock_aws
def test_allowlisted_bucket_is_skipped():
    s3 = boto3.client("s3", region_name="us-east-1")
    bucket = "public-assets-allowlisted"
    s3.create_bucket(Bucket=bucket)
    s3.put_bucket_acl(Bucket=bucket, ACL="public-read")

    result = handle_s3_event(_make_put_acl_event(bucket))

    assert result["status"] == "skipped"
    acl = s3.get_bucket_acl(Bucket=bucket)
    uris = [g.get("Grantee", {}).get("URI") for g in acl.get("Grants", [])]
    assert ALL_USERS_GROUP_URI in uris


@mock_aws
def test_running_handler_twice_is_safe():
    s3 = boto3.client("s3", region_name="us-east-1")
    bucket = "idempotent-bucket"
    s3.create_bucket(Bucket=bucket)
    s3.put_bucket_acl(Bucket=bucket, ACL="public-read")

    event = _make_put_acl_event(bucket)
    first = handle_s3_event(event)
    second = handle_s3_event(event)

    assert first["status"] == "remediated"
    assert second["status"] == "clean"
    _assert_all_public_access_blocked(s3, bucket)


@mock_aws
def test_missing_bucket_does_not_crash():
    result = handle_s3_event(_make_put_policy_event("does-not-exist"))
    assert result["status"] == "error"
