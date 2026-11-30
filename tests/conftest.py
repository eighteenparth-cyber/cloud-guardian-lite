"""Shared pytest fixtures for Cloud Guardian Lite.

Sets dummy AWS environment variables inside test fixtures only so moto's
mock_aws never attempts to look for real credentials.
"""

import pytest


@pytest.fixture(autouse=True)
def aws_dummy_credentials(monkeypatch):
    """Provide fake AWS credentials for offline moto testing."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
